"""Tk interface and background capture lifecycle."""
import os
from pathlib import Path
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk,filedialog
import webbrowser
from .updates import apply,fetch,default_store,safe_store
from .trust import PUBLIC_KEY,CATALOG_URL,APP_VERSION
from .location import load as load_location, save as save_location, candidates
from . import theme
from . import storage
from .capture_files import capture_destination
from .capture_library import migrate_legacy
from .capture_metadata import enable_tcp, forever_without_tcp
from .prerequisites import inspect_support, download_installer, launch_installer, setup_failure
from .releases import check as check_release, DOWNLOAD_PAGE

UNSUPPORTED='This WoW build needs a compatibility update.'
UNSUPPORTED_UPDATE='This WoW build needs a newer sniffer. Click Download to get it.'
RELEASE_CHECK_MS=6*60*60*1000
WORLD_TCP='In WoW chat, type /console userTCPSelection 1, then restart WoW.'
TCP_TEXTS={
    'offer':'TCP is off.',
    'pending':'Close WoW to turn on TCP.',
    'done':'TCP is set. Open WoW.',
    'confirmed':'TCP is on.',
    'unconfirmed':'TCP is set, but world data is still missing.',
    'failed':'TCP could not be turned on.',
}
LIMITS=('capture_limit','duration_limit','capture_flow_limit','session_archive_limit','owned_connection_limit')
# The first matching reason is shown with the last session.
REASONS=(
    (LIMITS,'The capture limit was reached.'),
    (('insufficient_capture_disk',),'Recording stopped because disk space ran low.'),
    (('capture_adapter_detached',),'Recording stopped when the network adapter disconnected.'),
    (('readonly_process_access_denied',),'Windows denied access to WoW. Run the sniffer as administrator.'),
    (('unsupported_game_connection',),"An IPv6 connection was not captured. Turn off IPv6 in WoW's network options."),
    (('capture_packet_loss',),'The capture driver dropped some packets.'),
    (('ordered_connection_not_captured','owned_game_flow_not_captured'),'Some game data is missing.'),
    (('capture_data_gap',),'Some packets were missed. Everything before the gap is saved.'),
    (('no_game_packets','no_owned_game_flow'),'No game connection was seen.'),
)
WARNINGS={
    'capture_limit_near':'Capture nearing its limit. Close WoW soon to finish this session.',
    'idle_adapter_lost':'An unused network adapter disconnected. Recording continues.',
    'adapter_skipped':'A network adapter is unavailable. The others are ready.',
    'game_already_open':'WoW was already open. Restart WoW to record everything.',
    'multiple_wow_clients':'Open only one WoW client. Recording starts when one remains.',
    'readonly_process_access_denied':'Windows denied access to WoW. Run the sniffer as administrator.',
    'world_tcp_not_selected':'World data may not be recorded.',
    'world_connection_uses_udp':'World data is not being recorded.',
    'capture_disk_low':'Disk space is running low. Close WoW soon to save this session.',
    'unsupported_game_connection':"An IPv6 connection is not recorded. Turn off IPv6 in WoW's network options.",
}


def session_summary(event,update_version=None,tcp_help=True):
    """Describe a finished session; the text stays visible while waiting for WoW."""
    count,errors=event['files'],event.get('errors',[])
    text='Last session: '+(f"{count} PKT {'file' if count==1 else 'files'} saved" if count else 'no PKT saved')
    if count and event.get('records'):text+=f", {event['records']:,} messages"
    text+='.'
    if event['state']=='saved':
        return text+(' Loss counters unavailable.' if event.get('capture_stats_status')=='unavailable' else '')
    if 'unsupported_build' in errors:return text+' '+(UNSUPPORTED_UPDATE if update_version else UNSUPPORTED)
    if 'ordered_connection_not_captured' in errors and event.get('forever'):return text+' World data is missing.'+(' '+WORLD_TCP if tcp_help else '')
    for codes,reason in REASONS:
        if any(code in codes for code in (*errors,event.get('reason'))):return text+' '+reason
    return text+' Some data needs review.'


def start(*,smoke_test=False):
    from .supervisor import supervise
    root=tk.Tk();root.title('HXARK Sniffer');root.geometry('600x350');root.minsize(540,340)
    if smoke_test:root.withdraw()
    family=theme.apply(root)
    folder=safe_store(default_store().parent)
    storage_problem=False
    try:storage_root=storage.load(folder)
    except (OSError,ValueError,TypeError):storage_root=folder;storage_problem=True
    captures=storage_root/'captures';dumps=storage_root/'dumps'
    pending_root=None;phase='starting';update_version=None
    events=queue.Queue();stop=threading.Event();running=False;closing=False;setting_up=False
    wow=load_location(folder) or Path(r'C:\Program Files (x86)\World of Warcraft\_retail_\Wow.exe')
    status=tk.StringVar(value='Starting…')
    detail=tk.StringVar(value='Getting ready to capture your game.')
    result_text=tk.StringVar(value='')
    notice_text=tk.StringVar(value='')
    panel=ttk.Frame(root,padding=28);panel.pack(fill='both',expand=True)
    heading=ttk.Frame(panel);heading.pack(fill='x')
    root._brand_mark=root._hxark_icon.subsample(16,16)
    ttk.Label(heading,image=root._brand_mark).pack(side='left',padx=(0,11))
    ttk.Label(heading,text='HXARK',font=(family,18,'bold')).pack(side='left')
    ttk.Label(heading,text=' / Sniffer',style='Muted.TLabel',font=(family,12)).pack(side='left',padx=(3,0))
    update_text=tk.StringVar(value='')
    update_bar=ttk.Frame(panel)
    ttk.Label(update_bar,textvariable=update_text,font=(family,10,'bold')).pack(side='left')
    def open_download():
        try:opened=webbrowser.open(DOWNLOAD_PAGE)
        except (OSError,webbrowser.Error):opened=False
        if not opened:result_text.set('Download it from '+DOWNLOAD_PAGE)
    ttk.Button(update_bar,text='Download',style='Primary.TButton',command=open_download).pack(side='right')
    card=ttk.Frame(panel,style='Card.TFrame',padding=20);card.pack(fill='both',expand=True,pady=(24,20))
    ttk.Label(card,text='LOCAL CAPTURE',style='CardMuted.TLabel',font=(family,9,'bold')).pack(anchor='w')
    state_label=ttk.Label(card,textvariable=status,style='Card.TLabel',font=(family,19,'bold'),wraplength=440)
    state_label.pack(anchor='w',pady=(10,7))
    detail_label=ttk.Label(card,textvariable=detail,style='CardMuted.TLabel',wraplength=440)
    detail_label.pack(anchor='w')
    result_label=ttk.Label(card,textvariable=result_text,style='Card.TLabel',wraplength=440,font=(family,10,'bold'))
    result_label.pack(anchor='w',pady=(12,0))
    notice_label=ttk.Label(card,textvariable=notice_text,style='Card.TLabel',wraplength=440,font=(family,10,'bold'))
    notice_label.configure(foreground=theme.DANGER)
    def show_notice(text):
        notice_text.set(text)
        if text:notice_label.pack(anchor='w',pady=(12,0))
        else:notice_label.pack_forget()
    tcp_state=None;tcp_ready=False;tcp_text=tk.StringVar(value='')
    tcp_bar=ttk.Frame(card,style='CardRow.TFrame')
    tcp_button=ttk.Button(tcp_bar,text='Turn on TCP',style='CardSmall.TButton')
    tcp_button.pack(side='right',padx=(12,0))
    tcp_label=ttk.Label(tcp_bar,textvariable=tcp_text,style='CardMuted.TLabel',wraplength=300)
    tcp_label.pack(side='left',fill='x',expand=True)
    def show_tcp(state):
        nonlocal tcp_state
        tcp_state=state;tcp_text.set(TCP_TEXTS.get(state,''))
        if state:tcp_bar.pack(fill='x',pady=(14,0))
        else:tcp_bar.pack_forget()
        if state in ('offer','failed'):tcp_button.pack(side='right',padx=(12,0))
        else:tcp_button.pack_forget()
        # During a session this would ask the user to open a game that is already open.
        if state=='done' and phase in ('awaiting_traffic','recording','saving'):tcp_bar.pack_forget()
    def offer_tcp():
        """Show the button only when the settings of an installed Forever client lack TCP."""
        if tcp_state in ('pending','failed'):return
        if forever_without_tcp(candidates(wow)):show_tcp('offer')
        elif tcp_state=='offer':show_tcp(None)
    def confirm_tcp(event):
        """Report success only after a session that really contains the world connection.

        A session that was already open when the setting changed proves nothing.
        """
        if tcp_state not in ('done','unconfirmed') or not event.get('forever'):return
        if event.get('world_recorded'):show_tcp('confirmed')
        elif tcp_ready and 'ordered_connection_not_captured' in event.get('errors',[]):
            show_tcp('offer' if forever_without_tcp(candidates(wow)) else 'unconfirmed')
    def turn_on_tcp():
        if tcp_state=='pending':return
        target=forever_without_tcp(candidates(wow))
        if target is None:show_tcp(None);return
        show_tcp('pending')
        def work():
            from .windows_inventory import find_processes
            try:
                # WoW writes its settings when it closes and would undo an earlier change.
                while find_processes(target):
                    if closing:return
                    time.sleep(.5)
                enable_tcp(target);result='done'
            except (OSError,ValueError):result='failed'
            events.put({'state':'tcp_changed','result':result})
        threading.Thread(target=work,daemon=True).start()
    tcp_button.configure(command=turn_on_tcp)
    def resize_card(event):
        tcp_label.configure(wraplength=max(160,event.width-190))
        for label in (state_label,detail_label,result_label,notice_label):label.configure(wraplength=max(180,event.width-42))
    card.bind('<Configure>',resize_card)
    bar=ttk.Frame(panel);bar.pack(fill='x')
    ttk.Label(bar,text=APP_VERSION,style='Muted.TLabel',font=(family,9)).pack(side='left')
    def open_captures():
        try:os.startfile(str(capture_destination(captures, dumps=dumps)))
        except (OSError,ValueError):
            result_text.set('Could not open captures. Your files remain saved on this PC.')
    ttk.Button(bar,text='Open captures',style='Primary.TButton',command=open_captures).pack(side='right')
    folder_button=ttk.Button(bar,text='Change folder')
    folder_button.pack(side='left',padx=(14,0))
    recovery=ttk.Button(bar,text='Locate WoW')
    setup_button=ttk.Button(card,text='Install capture support',style='Primary.TButton')
    if smoke_test:
        root.update_idletasks()
        result={'ui_initialized':True,'controls':['Open captures','Change folder'],
                'capture_started':False,'network_used':False,
                'automatic_capture':True,'theme':'hxark-dark','brand_icon_loaded':bool(root._brand_mark),
                'background':root.cget('background'),'first_run_setup':True}
        root.destroy();return result
    def launch():
        nonlocal running
        if running or closing:return
        try:
            if storage_problem:raise ValueError('invalid_capture_folder')
            storage.prepare(storage_root)
        except (OSError,ValueError):
            status.set('Capture folder unavailable')
            detail.set('Connect your drive or choose another folder with Change folder.');return
        clients=candidates(wow)
        if not clients:
            status.set('WoW not found');detail.set('Select Wow.exe once.');recovery.pack(side='left');return
        recovery.pack_forget();running=True;stop.clear()
        def work():
            try:
                try:
                    if migrate_legacy(captures,dumps)['failed']:
                        events.put({'state':'library_warning'})
                except (OSError,ValueError):
                    events.put({'state':'library_warning'})
                try:
                    if CATALOG_URL:apply(fetch(CATALOG_URL),default_store(),PUBLIC_KEY)
                except Exception:pass  # The signed installed profile remains usable offline.
                from .automatic import recover_sessions
                try:recover_sessions(captures,dumps,events.put)
                except OSError:events.put({'state':'library_warning'})
                supervise(clients,captures,stop,events.put,dumps=dumps)
            except Exception as exc:
                messages={
                    'unsupported_build':UNSUPPORTED,
                    'update_in_progress':'Another sniffer is already running.',
                    'capture_adapter_unavailable':'No capture interface available. Check Wireshark/Npcap.',
                    'too_many_capture_adapters':'Too many network adapters. Disable the ones you do not use.',
                }
                message=messages.get(str(exc),'Capture unavailable. Check Wireshark/Npcap and the local receipt.')
                events.put({'state':'error','message':message})
            finally:events.put({'state':'finished'})
        threading.Thread(target=work,daemon=True).start()
    def check_support():
        nonlocal setting_up
        if running or setting_up or closing:return
        setting_up=True;stop.clear();setup_button.pack_forget();recovery.pack_forget()
        status.set('Checking capture support…');detail.set('Preparing your sniffer.')
        def work():
            try:events.put({'state':'support_checked','support':inspect_support()['state']})
            except Exception:events.put({'state':'support_checked','support':'unavailable'})
        threading.Thread(target=work,daemon=True).start()
    def install_support():
        nonlocal setting_up
        if running or setting_up or closing:return
        setting_up=True;stop.clear();setup_button.pack_forget()
        result_text.set('')
        status.set('Downloading capture support…')
        detail.set('Official Wireshark installer. Review its setup and Windows prompts.')
        def work():
            try:
                path=download_installer(folder/'setup',stop,lambda n:events.put({'state':'setup_progress','percent':n}))
                if stop.is_set():raise ValueError('setup_cancelled')
                events.put({'state':'setup_installing'})
                launch_installer(path,stop)
                events.put({'state':'setup_finished'})
            except Exception as exc:
                code=setup_failure(exc)
                events.put({'state':'setup_error','cancelled':code=='setup_cancelled','code':code})
        threading.Thread(target=work,daemon=True).start()
    def locate():
        nonlocal wow
        value=filedialog.askopenfilename(filetypes=[('WoW','Wow.exe')])
        if value:
            try:wow=save_location(folder,Path(value))
            except (OSError,ValueError):
                status.set('Location not saved');detail.set('Select an existing Wow.exe in a local folder.');return
            check_support()
    recovery.configure(command=locate)
    def apply_folder(value):
        nonlocal storage_root,captures,dumps,storage_problem
        try:
            storage_root=storage.save(folder,value)
        except (OSError,ValueError,TypeError):
            status.set('Folder not saved')
            detail.set('Choose an available folder that allows capture files to be saved.');return
        captures=storage_root/'captures';dumps=storage_root/'dumps';storage_problem=False
        result_text.set('Capture folder changed. Existing files stay in their original folder.')
        check_support()
    def choose_folder():
        nonlocal pending_root
        if closing or setting_up or pending_root is not None:return
        if running and phase not in ('waiting','network_wait'):return
        value=filedialog.askdirectory(title='Capture folder',initialdir=str(storage_root if storage_root.is_dir() else folder),mustexist=True)
        if not value:return
        if running:
            # The game may have opened while the folder dialog was visible.
            from .windows_inventory import find_process
            for path in candidates(wow):
                try:find_process(path)
                except ValueError as exc:
                    if str(exc)=='wow_process_not_unique_or_not_running':continue
                except OSError:pass
                result_text.set('Close WoW before changing the capture folder.');return
            if phase not in ('waiting','network_wait'):
                result_text.set('Close WoW before changing the capture folder.');return
            pending_root=Path(value);stop.set()
            status.set('Changing capture folder…');detail.set('Finishing the idle capture.')
        else:apply_folder(Path(value))
    folder_button.configure(command=choose_folder)
    def look_for_release():
        def work():
            try:version=check_release(APP_VERSION)
            except Exception:return  # Offline use continues unchanged.
            if version:events.put({'state':'release_available','version':version})
        threading.Thread(target=work,daemon=True).start()
        root.after(RELEASE_CHECK_MS,look_for_release)
    def poll():
        nonlocal running,setting_up,pending_root,phase,update_version,tcp_ready
        try:
            while True:
                event=events.get_nowait();state=event['state']
                if state=='release_available':
                    # Independent of the capture state and of a pending folder change.
                    update_version=event['version']
                    update_text.set('New version available: '+update_version)
                    update_bar.pack(fill='x',pady=(18,0),before=card)
                    if detail.get()==UNSUPPORTED:detail.set(UNSUPPORTED_UPDATE)
                    continue
                if state=='tcp_changed':
                    tcp_ready=phase=='waiting';show_tcp(event['result']);continue
                if pending_root is not None and state!='finished':continue
                phase=state
                if state=='support_checked':
                    setting_up=False
                    if closing:root.destroy();return
                    if event['support']=='ready':launch()
                    elif event['support']=='missing':
                        status.set('One-time setup');detail.set('Install Wireshark with Npcap. Then open WoW as usual.')
                        setup_button.configure(text='Install capture support',command=install_support);setup_button.pack(anchor='w',pady=(12,0))
                    else:
                        status.set('Capture support needs attention')
                        detail.set('Wireshark is installed, but capture is unavailable. Check Npcap or reconnect your network.')
                        setup_button.configure(text='Check again',command=check_support);setup_button.pack(anchor='w',pady=(12,0))
                elif state=='setup_progress':
                    detail.set('Official Wireshark download · '+str(event['percent'])+'%')
                elif state=='setup_installing':
                    status.set('Finish setup');detail.set('Accept the installer and Windows prompts. Keep Npcap selected.')
                elif state=='setup_finished':
                    setting_up=False
                    if closing:root.destroy();return
                    check_support()
                elif state=='setup_error':
                    setting_up=False
                    if closing:root.destroy();return
                    status.set('Setup cancelled' if event['cancelled'] else 'Setup could not finish')
                    messages={
                        'installer_unavailable':'Download unavailable. Retry setup or install Wireshark with Npcap manually.',
                        'download_failed':'Download failed. Check your connection and retry setup.',
                        'network_or_file_unavailable':'Check your connection and available disk space, then retry setup.',
                        'certificate_verification_failed':'Secure download failed. Check the Windows date and certificate settings.',
                        'setup_access_denied':'Windows denied access. Check folder permissions and retry setup.',
                        'installer_verification_failed':'The download could not be verified. Retry setup.',
                        'installer_timeout':'The download timed out. Check your connection and retry setup.',
                    }
                    detail.set(messages.get(event['code'],'You can retry. No capture has started.'))
                    if not event['cancelled']:result_text.set('Setup: '+event['code'])
                    setup_button.configure(text='Retry setup',command=install_support);setup_button.pack(anchor='w',pady=(12,0))
                elif state=='finished':
                    running=False
                    if closing:root.destroy();return
                    if pending_root is not None:
                        value=pending_root;pending_root=None;apply_folder(value)
                elif state=='error':
                    state_label.configure(foreground=theme.DANGER)
                    status.set('Needs attention')
                    detail.set(UNSUPPORTED_UPDATE if update_version and event['message']==UNSUPPORTED else event['message'])
                elif state=='saved':
                    state_label.configure(foreground=theme.TEXT)
                    confirm_tcp(event);show_notice('');result_text.set(session_summary(event))
                    status.set('Capture saved');detail.set('Your files are ready in Open captures.')
                elif state=='incomplete':
                    state_label.configure(foreground=theme.DANGER)
                    offer_tcp();confirm_tcp(event);show_notice('');result_text.set(session_summary(event,update_version,tcp_help=tcp_state in (None,'failed')))
                    status.set('Capture needs review');detail.set('Captured data and diagnostics are kept on this PC.')
                elif state=='warning':
                    code=event.get('code')
                    if code in ('world_tcp_not_selected','world_connection_uses_udp'):offer_tcp()
                    if code=='unsupported_build':show_notice(UNSUPPORTED_UPDATE if update_version else UNSUPPORTED)
                    else:
                        text=WARNINGS.get(code,'Capture needs review.')
                        if code=='world_connection_uses_udp' and tcp_state in (None,'failed'):text+=' '+WORLD_TCP
                        show_notice(text)
                elif state=='recovered':
                    result_text.set('Recovered '+str(event['files'])+' PKT '+('file' if event['files']==1 else 'files')+' from an interrupted session.')
                elif state=='library_warning':
                    result_text.set('Some older captures need review. Originals remain saved.')
                else:
                    state_label.configure(foreground=theme.TEXT)
                    if state in ('arming','network_wait'):show_notice('')
                    if state=='waiting':
                        offer_tcp()
                        if tcp_state=='done':tcp_ready=True
                    if tcp_state=='done':show_tcp('done')
                    if state=='recording' and tcp_state=='confirmed':show_tcp(None)
                    labels={'recovering':'Recovering an interrupted session…','unsupported':'This WoW build is not supported yet',
                            'arming':'Preparing network capture…','waiting':'Ready · waiting for WoW',
                            'awaiting_traffic':'WoW detected · waiting for game packets',
                            'network_wait':'Waiting for network…',
                            'recording':'Recording WoW','saving':'Saving PKT…'}
                    text=labels.get(state,state)
                    if type(event.get('percent')) is int:text+=' '+str(event['percent'])+'%'
                    status.set(text)
                    details={'recovering':'Saving packets from a session that was cut short.',
                             'unsupported':'This session is not recorded. Close WoW to continue.',
                             'arming':'Finding your game connection.',
                             'waiting':'Open WoW and play. Your PKT saves when you close the game.',
                             'awaiting_traffic':'Waiting for your first game connection.',
                             'recording':'Close WoW when finished. Your PKT saves automatically.',
                             'saving':'Checking and saving your captured packets.',
                             'network_wait':'Capture resumes automatically when your network is ready. Open WoW after Ready appears.'}
                    detail.set(details.get(state,''))
                    if state=='network_wait' and 'insufficient_capture_disk' in event.get('errors',[]):
                        status.set('Not enough disk space');detail.set('Capture starts automatically after you free some space.')
                    elif state=='network_wait' and 'client_changed' in event.get('errors',[]):
                        status.set('WoW is updating');detail.set('Capture starts automatically when the update finishes.')
        except queue.Empty:pass
        folder_button.state(['!disabled'] if not closing and not setting_up and pending_root is None and
                            (not running or phase in ('waiting','network_wait')) else ['disabled'])
        theme.fit_content(root,panel)
        root.after(150,poll)
    def close():
        nonlocal closing
        closing=True;stop.set()
        if running or setting_up:status.set('Finishing…');return
        root.destroy()
    root.protocol('WM_DELETE_WINDOW',close);poll();check_support();look_for_release();root.mainloop()
