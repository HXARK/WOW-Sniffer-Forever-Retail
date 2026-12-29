"""Capture lifecycle: arm interfaces, track the WoW process, drain and decode.

Only process-owned IPv4 connections are persisted. A held process handle
distinguishes process exit from PID reuse.
"""
import ctypes as C
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
import uuid

from .windows_inventory import _apis, U32, PTR, find_processes, process_path, tcp_rows, udp_wildcard_ports, adapter_addresses
from .windows_session import snapshot
from .local_secrets import protect, unprotect
from .maintenance import inspect_build
from .profiles import is_forever
from .limits import MAX_SECONDS, MAX_BYTES, MAX_PACKETS, MAX_CONNECTIONS, MAX_SNAPSHOTS

MAX_ADAPTERS = 8
# Saving writes a working PKT and its published copy, each often twice the input.
EXPORT_RESERVE = 4
DISK_STOP = 256 * 1024**2
DISK_WARN = 512 * 1024**2


class ProcessOwner:
    def __init__(self, wow):
        paths = wow if isinstance(wow, (tuple, list)) else (wow,)
        if not 1 <= len(paths) <= 8:
            raise ValueError('invalid_client_selection')
        self.clients = tuple(dict.fromkeys(Path(path).resolve(strict=True) for path in paths))
        self.wow = self.clients[0]
        self.k = _apis()
        self.k.GetExitCodeProcess.argtypes = [PTR, C.POINTER(U32)]
        self.k.GetExitCodeProcess.restype = C.c_int
        self.pid = self.handle = None
        self.exited = False
        self.rows = ()
        self.next_discovery = 0
        self.unsupported_rows = ()
        self.ipv6_inventory_complete = True
        self.next_ipv6 = 0
        self.udp_world = False
        self.already_open = self.multiple = False
        self.next_rows = 0

    def poll(self):
        if self.exited:
            return
        newly_attached = self.handle is None
        if self.handle is None:
            if time.monotonic() < self.next_discovery:
                return
            self.next_discovery = time.monotonic() + 1
            found = []
            for path in self.clients:
                found.extend((path, pid) for pid in find_processes(path))
            # Never choose between clients. Attach once only one remains.
            self.multiple = len(found) > 1
            if len(found) != 1:
                return
            self.wow, pid = found[0]
            handle = self.k.OpenProcess(0x1000, False, pid)
            if not handle:
                return  # It may have closed between discovery and OpenProcess.
            try:
                code = U32()
                if not self.k.GetExitCodeProcess(handle, C.byref(code)):
                    raise ValueError('process_identity_unavailable')
                if code.value != 259:
                    self.k.CloseHandle(handle)
                    return
                if os.path.normcase(process_path(self.k, handle)) != os.path.normcase(str(self.wow)):
                    raise ValueError('process_identity_changed')
            except BaseException:
                self.k.CloseHandle(handle)
                raise
            self.pid, self.handle = pid, handle
        code = U32()
        if not self.k.GetExitCodeProcess(self.handle, C.byref(code)):
            raise ValueError('process_identity_unavailable')
        if code.value != 259:
            if newly_attached:
                self.close()
                self.pid = None
            else:
                self.exited = True
            self.rows = ()
            return
        if not newly_attached and time.monotonic() < self.next_rows:
            return
        self.next_rows = time.monotonic() + .1
        rows = tcp_rows(self.pid, connecting=True)
        if time.monotonic() >= self.next_ipv6:
            try:
                self.unsupported_rows = tuple((tuple(r['client']), tuple(r['server']))
                    for r in tcp_rows(self.pid, connecting=True, ipv6=True)
                    if r['server'][1] == 3724 and not ipaddress.ip_address(r['server'][0]).is_loopback)
            except (ValueError, OSError):
                self.ipv6_inventory_complete = False
            try:
                # Forever opens this socket when the world connection uses UDP.
                self.udp_world = self.udp_world or bool(rows and udp_wildcard_ports(self.pid))
            except (ValueError, OSError):
                pass  # Only an early hint. The saved session is checked separately.
            self.next_ipv6 = time.monotonic() + 1
        # Discard rows if the process exited during the table read.
        if not self.k.GetExitCodeProcess(self.handle, C.byref(code)):
            raise ValueError('process_identity_unavailable')
        if code.value != 259:
            self.unsupported_rows = ()
            if newly_attached:
                self.close()
                self.pid = None
            else:
                self.exited = True
            self.rows = ()
        else:
            self.rows = tuple((tuple(r['client']), tuple(r['server'])) for r in rows if r['server'][1] == 3724)
            if newly_attached:
                # Connections that already exist cannot be recorded from their start.
                self.already_open = bool(self.rows)

    def close(self):
        if self.handle is not None:
            self.k.CloseHandle(self.handle)
            self.handle = None


def capture_adapters(dumpcap=None):
    """Use the intersection of OS IPv4 addresses and Npcap devices."""
    if dumpcap is None:
        from .prerequisites import find_dumpcap
        dumpcap = find_dumpcap()
    try:
        result = subprocess.run([str(dumpcap), '-D'], capture_output=True,
                                timeout=10, creationflags=0x08000000, check=True)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        raise ValueError('capture_adapter_query_failed') from None
    # GUIDs are ASCII; interface names may use a different code page.
    devices = {x.decode('ascii').lower() for x in re.findall(rb'\\Device\\NPF_\{[0-9a-fA-F-]{36}\}', result.stdout)}
    found = sorted((local, interface) for local, interface in adapter_addresses().items()
                   if interface.lower() in devices and not ipaddress.IPv4Address(local).is_loopback)
    if not found:
        raise ValueError('capture_adapter_unavailable')
    if len({interface.lower() for _, interface in found}) > MAX_ADAPTERS:
        raise ValueError('too_many_capture_adapters')
    return found


class SessionArchive:
    def __init__(self, wow, output, verified):
        self.wow, self.output, self.verified = wow, output, verified
        self.paths, self.digests = [], set()
        self.last_error = None

    def sample(self, pid):
        try:
            value = snapshot(self.wow, expected_pid=pid, verified_image=self.verified)
        except ValueError as exc:
            if str(exc) in {'client_changed_during_capture', 'process_identity_changed',
                            'readonly_process_access_denied', 'session_profile_mismatch'}:
                raise
            # The game rewrites these fields while connecting. Try again shortly.
            self.last_error = 'session_not_ready'
            return
        raw = json.dumps(value, sort_keys=True).encode()
        # Decoding uses the session value only. Per-connection slots change constantly.
        digest = hashlib.sha256(str(value['session']).encode()).digest()
        if digest in self.digests:
            return
        if len(self.paths) >= MAX_SNAPSHOTS:
            raise ValueError('session_archive_limit')
        destination = self.output / f'private-session-{len(self.paths)+1:02d}.dpapi'
        with destination.open('xb') as f:
            f.write(protect(raw))
        self.paths.append(destination)
        self.digests.add(digest)
        self.last_error = None


def _progress(folders, notify):
    """Report whole percentages of the captured bytes, never going back on a retry."""
    total = max(1, sum(p.stat().st_size for folder in folders for p in Path(folder).glob('world-*.pcap')))
    shown = [None]
    def report(done):
        percent = min(99, int(100*done/total))
        if shown[0] is None or percent > shown[0]:
            shown[0] = percent
            notify(percent)
    return report


def export_captures(output, adapter_outputs, secrets, *, process_exited, dumps=None, metadata=None,
                    interrupted=False, progress=None):
    """Try session snapshots and export validated PKT candidates.

    A connection with missing data keeps the messages before the gap and is
    marked as recovered. The original network data always stays in the session.
    """
    from scripts.sniffer_decode_session import decode
    results = []
    done = 0
    report = _progress(adapter_outputs, progress) if progress is not None else None
    context_path = output / 'private-metadata.json'
    if metadata is not None:
        from .capture_metadata import validate_metadata
        metadata = validate_metadata(metadata)
    elif context_path.exists():
        from .capture_metadata import validate_metadata
        with context_path.open('rb') as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:raise ValueError('capture_metadata_limit')
        metadata = validate_metadata(json.loads(raw))
    candidates = output / 'private-candidates'
    candidates.mkdir()
    for source_dir in adapter_outputs:
        flows_path = source_dir / 'private-flows.json'
        if not flows_path.exists():
            continue
        flows = json.loads(flows_path.read_text())
        if not isinstance(flows, list) or len(flows) > MAX_CONNECTIONS:
            raise ValueError('invalid_flow_selection')
        for index, flow in enumerate(flows):
            if not re.fullmatch(r'world-\d{2,3}\.pcap', flow.get('file', '')):
                raise ValueError('invalid_capture_file')
            number = len(results)+1
            record = {'file': f'world-{number:03d}.pkt', 'ok': False, 'code': 'authenticated_decode_incomplete'}
            # Accept a gap only after every snapshot failed to decode the whole connection.
            attempts = [(partial, attempt, secret) for partial in ((True,) if interrupted else (False, True))
                        for attempt, secret in enumerate(secrets)]
            try:
                size = (source_dir / flow['file']).stat().st_size
            except OSError:
                size = 0
            # Checking and copying the finished PKT takes the last part.
            options = {} if report is None else {'progress': lambda read, start=done: report(start+read*.85)}
            for partial, attempt, secret in attempts:
                temporary = candidates / f'{number:03d}-{attempt:02d}.pkt'
                try:
                    receipt = decode(source_dir / flow['file'], temporary, secret, flows_path, index,
                                     process_exited=process_exited and not partial, max_bytes=MAX_BYTES, max_packets=MAX_PACKETS,
                                     metadata=metadata, connection_index=number,
                                     interrupted=partial, **options)
                except (ValueError, OSError, TypeError, KeyError, IndexError) as exc:
                    try:
                        temporary.with_name(temporary.name+'.partial').unlink(missing_ok=True)
                    except OSError:
                        pass
                    if partial == interrupted and type(exc) is ValueError and str(exc) in {
                        'unsupported_authentication_layout','unsupported_challenge_layout',
                        'handshake_incomplete','encryption_enable_not_confirmed',
                        'encryption_ack_not_confirmed','message_limit','decoded_batch_limit',
                        'authentication_failed','missing_tcp_handshake','connection_reset'}:
                        record['code'] = str(exc)
                    continue
                # Keep private inputs outside the user-facing dumps library.
                try:
                    if dumps is not None:
                        from .capture_library import publish_capture
                        published = publish_capture(temporary, dumps, output.name, number,
                                                    receipt['pkt_sha256'], remove_source=True)
                        record = dict(published, ok=True, receipt=receipt)
                    else:
                        # Legacy CLI layout retained for existing diagnostic tools.
                        os.link(temporary, output / record['file'])
                        temporary.unlink()
                        record = {'file': record['file'], 'ok': True, 'receipt': receipt}
                except (OSError, ValueError):
                    record['code'] = 'capture_publish_failed'
                    # Keep the candidate for recovery; another key cannot fix a filesystem error.
                if partial and not interrupted:
                    record['recovered'] = True
                break
            results.append(record)
            done += size
            if report is not None:
                report(done)
    return results


def recover_sessions(captures, dumps, notify=lambda value: None):
    """Export sessions that ended without a result, such as after a shutdown."""
    from .capture_library import SESSION
    from .capture_quality import write_session_metadata
    from .updates import update_lock, safe_store, default_store
    captures = Path(captures)
    saved = 0
    with update_lock(safe_store(default_store())):
        for output in sorted(captures.iterdir()) if captures.is_dir() else ():
            if not SESSION.fullmatch(output.name) or output.is_symlink() or (output/'result.json').exists():
                continue
            secrets = sorted(output.glob('private-session-*.dpapi'))
            folders = sorted(output.glob('private-adapter-*'))
            size = sum(p.stat().st_size for f in folders for p in f.glob('world-*.pcap'))
            if (not secrets or not size or
                    shutil.disk_usage(captures).free < DISK_STOP + EXPORT_RESERVE*size):
                continue
            notify({'state': 'recovering'})
            try:
                key = json.loads(unprotect(secrets[0].read_bytes()))
                shutil.rmtree(output/'private-candidates', ignore_errors=True)
                results = export_captures(output, folders, secrets, process_exited=False,
                                          dumps=Path(dumps)/output.name, interrupted=True,
                                          progress=lambda percent: notify({'state': 'recovering', 'percent': percent}))
            except (OSError, ValueError, KeyError, TypeError):
                continue
            result = {'build': key['build'], 'reason': 'sniffer_terminated', 'captures': results,
                      'complete': False, 'errors': [{'code': 'sniffer_terminated'}],
                      'session_folder': output.name, 'uploaded': False, 'warnings': [],
                      'session_snapshots': len(secrets), 'uncaptured_owned_connections': 0,
                      'unsupported_game_connections': 0, 'capture_stats_status': 'unavailable',
                      'capture_dropped_packets': None}
            try:
                if any(r['ok'] for r in results):
                    write_session_metadata(Path(dumps)/output.name, result, key, None)
                with (output/'result.json').open('x') as f:
                    json.dump(result, f, indent=2)
            except (OSError, ValueError, KeyError):
                pass
            saved += sum(r['ok'] for r in results)
    if saved:
        notify({'state': 'recovered', 'files': saved})
    return saved


def run_session(wow, captures, stop, notify=lambda value: None, *,
                owner_factory=ProcessOwner, adapters_factory=capture_adapters,
                archive_factory=SessionArchive, capture=None, export=export_captures,
                inspect=inspect_build, exit_grace=1.0, seconds=MAX_SECONDS, dumps=None):
    from .capture_metadata import capture_context, prefers_tcp
    context = None
    from scripts.sniffer_capture_start import run_capture
    from .updates import update_lock, safe_store, default_store
    capture = capture or run_capture
    paths = wow if isinstance(wow, (tuple, list)) else (wow,)
    if not 1 <= len(paths) <= 8:
        raise ValueError('invalid_client_selection')
    clients = {}
    for path in paths:
        path = Path(path).resolve(strict=True)
        stat = path.stat()
        observation = inspect(path)
        if (path.stat().st_size, path.stat().st_mtime_ns) != (stat.st_size, stat.st_mtime_ns):
            raise ValueError('client_changed_during_capture')
        clients[path] = (observation, {'stat': (stat.st_size, stat.st_mtime_ns),
                        'build': observation['build'], 'sha256': observation['image_sha256']})
    if not any(value[0]['capture_allowed'] for value in clients.values()):
        raise ValueError('unsupported_build')
    wow = next(iter(clients))
    observation, verified = clients[wow]
    archive = None
    # Use one collector per interface, including interfaces with multiple IPs.
    adapters = list({interface.lower(): (local, interface)
                     for local, interface in adapters_factory()}.values())
    if not 1 <= len(adapters) <= MAX_ADAPTERS:
        raise ValueError('capture_adapter_unavailable')
    captures = Path(captures)
    captures.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(captures).free < DISK_WARN:
        raise ValueError('insufficient_capture_disk')
    output = captures / (datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
    output.mkdir()
    session_dumps = Path(dumps)/output.name if dumps is not None else None
    halt = threading.Event()
    workers, folders, ready, errors, receipts = [], [], set(), [], {}
    idle_lost = set()
    progress = {}
    owned_connections = set()
    unsupported_connections = set()
    warnings = set()
    session_started = None
    blocked = metadata_failed = False
    mutex = threading.Lock()
    reason = 'user_stopped'
    def emit(state, **values):
        notify({'state': state, **values})
    def warn(code):
        if code not in warnings:
            warnings.add(code)
            emit('warning', code=code)
    def release_idle_adapters():
        """Stop tracking failed adapters that carried no game traffic.

        The remaining collectors keep recording. A game connection that was only
        on the failed adapter is still reported as an uncaptured connection.
        """
        with mutex:
            errors[:] = [e for e in errors if e.get('adapter') not in idle_lost]
            failed_adapters = {e['adapter'] for e in errors if 'adapter' in e}
            if not ready - idle_lost - failed_adapters:
                return
            if owner.pid is None:
                # Before the game, a detach rearms every current adapter instead.
                idle = {e['adapter'] for e in errors if 'adapter' in e and e['code'] != 'capture_adapter_detached'}
            else:
                idle = {i for i in failed_adapters if receipts.get(i, {}).get('persisted_packets') == 0}
            idle_lost.update(idle)
            errors[:] = [e for e in errors if e.get('adapter') not in idle_lost]
        if idle:
            warn('adapter_skipped' if owner.pid is None else 'idle_adapter_lost')
    def worker(index, local, interface, folder):
        def armed():
            with mutex:
                ready.add(index)
        def report(value):
            with mutex:
                progress[index] = value
        try:
            receipts[index] = capture(folder, interface=interface, local=local, servers=None,
                server_port=3724, interface_scope=True, owner=lambda: [] if blocked else list(owner.rows), seconds=seconds,
                on_ready=armed, on_progress=report, stop_requested=halt, max_bytes=MAX_BYTES,
                max_packets=MAX_PACKETS, duration_started=lambda: session_started)
        except Exception as exc:
            safe = {'capture_limit', 'capture_flow_limit', 'capture_quarantine_full', 'capture_not_ready',
                    'capture_tuple_reused', 'capture_process_failed', 'truncated_ipv4', 'truncated_tcp',
                    'fragmented_ipv4','truncated_pcap','capture_reader_failed','capture_adapter_detached'}
            # Preserve bounded technical counters on a failed collector too.
            # Record them first: they decide whether the lost adapter was in use.
            try:
                failed_receipt = json.loads((folder/'receipt.json').read_text())
                receipts[index] = {key: value for key, value in failed_receipt.items()
                                   if key in {'candidate_packets','persisted_packets','owner_observations',
                                              'matching_owner_observations'} and type(value) is int and value >= 0}
            except (OSError, ValueError, AttributeError):
                pass
            with mutex:
                errors.append({'adapter': index, 'code': str(exc) if str(exc) in safe else 'adapter_capture_failed'})
    with update_lock(safe_store(default_store())):
        owner = owner_factory(wow if len(clients) == 1 else tuple(clients))
        try:
            for index, (local, interface) in enumerate(adapters):
                folder = output / f'private-adapter-{index+1:02d}'
                folders.append(folder)
                t = threading.Thread(target=worker, args=(index, local, interface, folder), daemon=True)
                workers.append(t)
                t.start()
            started = time.monotonic()
            exited_at = None
            next_snapshot = next_client_check = 0
            last_state = 'arming'
            emit(last_state, adapters=0)
            while not stop.is_set():
                owner.poll()
                now = time.monotonic()
                if owner.pid is not None and session_started is None:
                    session_started = now
                    wow = getattr(owner, 'wow', wow)
                    observation, verified = clients[wow]
                    if observation['capture_allowed']:
                        archive = archive_factory(wow, output, verified)
                    else:
                        # Wait for this client to close. Its traffic is not saved.
                        blocked = True
                        warn('unsupported_build')
                    if getattr(owner, 'already_open', False) and not blocked:
                        warn('game_already_open')
                if owner.pid is None:
                    if getattr(owner, 'multiple', False):
                        warn('multiple_wow_clients')
                    if now >= next_client_check:
                        next_client_check = now+2
                        if any(not path.is_file() or (path.stat().st_size, path.stat().st_mtime_ns) != value[1]['stat']
                               for path, value in clients.items()):
                            reason = 'client_changed'  # WoW was updated while waiting.
                            break
                if owner.pid is not None and not owner.exited and context is None and not blocked:
                    context = capture_context(wow)
                    try:
                        with (output/'private-metadata.json').open('x', encoding='utf-8') as stream:
                            json.dump(context, stream, indent=2)
                    except OSError:
                        metadata_failed = True
                    if is_forever(observation['build']) and prefers_tcp(wow) is False:
                        warn('world_tcp_not_selected')
                if not blocked:
                    owned_connections.update(owner.rows)
                    unsupported_connections.update(getattr(owner, 'unsupported_rows', ()))
                if len(unsupported_connections) > MAX_ADAPTERS * MAX_CONNECTIONS:
                    raise ValueError('owned_connection_limit')
                if len(owned_connections) > MAX_ADAPTERS * MAX_CONNECTIONS:
                    raise ValueError('owned_connection_limit')
                release_idle_adapters()
                now = time.monotonic()
                with mutex:
                    armed_count = len(ready - idle_lost)
                    expected = len(adapters) - len(idle_lost)
                    failed = bool(errors)
                    pending = set(range(len(adapters))) - ready - idle_lost - {e.get('adapter') for e in errors}
                    captured = sum(v.get('persisted_packets', 0) for v in progress.values())
                    used = max(sum(v.get('input_bytes', 0) for v in progress.values())/MAX_BYTES,
                               sum(v.get('candidate_packets', 0) for v in progress.values())/MAX_PACKETS,
                               max((v.get('tracked_connections', 0) for v in progress.values()), default=0)/MAX_CONNECTIONS)
                    reserve = EXPORT_RESERVE * sum(v.get('input_bytes', 0) for v in progress.values())
                if not owner.exited:
                    if unsupported_connections:warn('unsupported_game_connection')
                    if getattr(owner, 'udp_world', False) and is_forever(observation['build']):
                        warn('world_connection_uses_udp')
                    if (used >= .8 or
                        (session_started is not None and now-session_started >= seconds*.9)):
                        warn('capture_limit_near')
                if owner.exited:
                    if exited_at is None:
                        exited_at = now
                        emit('saving')
                    if now-exited_at >= exit_grace:
                        reason = 'process_exited'
                        break
                elif archive is not None and owner.rows and now >= next_snapshot:
                    try:
                        archive.sample(owner.pid)
                    except (ValueError, OSError) as exc:
                        owner.poll()
                        if not owner.exited:
                            if str(exc) != 'readonly_process_access_denied':raise
                            warn(str(exc))  # Keep the network data and try again.
                    next_snapshot = now+1
                state = ('recording' if captured else 'awaiting_traffic') if owner.pid is not None else 'waiting'
                if blocked:
                    state = 'unsupported'
                elif armed_count != expected:
                    state = 'arming'
                if not owner.exited and state != last_state:
                    emit(state, adapters=armed_count)
                    last_state = state
                # Before the game, let the other adapters finish arming first.
                if failed and not (owner.pid is None and pending and now-started <= 12):
                    reason = 'adapter_error'
                    break
                if used >= 1 or not failed and not all(t.is_alive() for i, t in enumerate(workers) if i not in idle_lost):
                    reason = 'capture_limit'
                    break
                if session_started is not None and now-session_started >= seconds:
                    reason = 'duration_limit'
                    break
                if now-started > 12 and armed_count != expected:
                    if not armed_count:
                        raise ValueError('capture_not_ready')
                    with mutex:idle_lost.update(set(range(len(adapters))) - ready)
                    warn('adapter_skipped')
                free = shutil.disk_usage(output).free
                if free < DISK_WARN + reserve:warn('capture_disk_low')
                if free < DISK_STOP + reserve:
                    raise ValueError('insufficient_capture_disk')
                stop.wait(.05)
        except Exception as exc:
            reason = 'supervisor_error'
            safe = {'client_changed_during_capture', 'process_identity_changed', 'session_archive_limit',
                    'capture_not_ready', 'insufficient_capture_disk', 'owned_connection_limit'}
            errors.append({'code': str(exc) if str(exc) in safe else 'automatic_capture_failed'})
        finally:
            halt.set()
            for thread in workers:
                thread.join(20)
            owner.close()
        if any(t.is_alive() for t in workers):
            raise ValueError('capture_shutdown_incomplete')
        if reason == 'process_exited':
            release_idle_adapters()  # An adapter may detach while collectors close.
        if metadata_failed:
            errors.append({'code': 'capture_metadata_save_failed'})
        if blocked:
            errors.append({'code': 'unsupported_build'})
        elif 'readonly_process_access_denied' in warnings and not archive.paths:
            errors.append({'code': 'readonly_process_access_denied'})
        if owner.pid is not None:
            emit('saving')
        secrets = archive.paths if archive is not None else []
        try:
            options = {'dumps': session_dumps} if session_dumps is not None else {}
            if context is not None:options['metadata'] = context
            # Every early end still leaves valid packets before the cut.
            if reason != 'process_exited':options['interrupted'] = True
            if owner.pid is not None:options['progress'] = lambda percent: emit('saving', percent=percent)
            results = export(output, folders, secrets, process_exited=reason == 'process_exited', **options)
        except Exception:
            errors.append({'code':'export_failed'})
            results = []
        totals = {key: sum(value.get(key, 0) for value in receipts.values()) for key in (
            'candidate_packets','persisted_packets','owner_observations','matching_owner_observations')}
        captured_connections = set()
        for folder in folders:
            try:
                flows = json.loads((folder/'private-flows.json').read_text())
                if not isinstance(flows, list) or len(flows) > MAX_CONNECTIONS:
                    raise ValueError('invalid_flow_selection')
                captured_connections.update((tuple(f['client']), tuple(f['server']))
                                            for f in flows if f.get('packets', 0) > 0)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                # Treat missing or invalid collector records as incomplete capture.
                continue
        missing_connections = len(owned_connections - captured_connections)
        # The server orders every connection after the first one. An order without
        # a recorded connection means game data travelled where we do not capture.
        decoded = [r['receipt'] for r in results if r.get('ok') and 'receipt' in r]
        missing_orders = max(0, sum(r.get('connections_ordered', 0) for r in decoded)
                             - sum(r.get('continued_connection', False) for r in decoded)
                             - (len(results) - len(decoded)) - missing_connections)
        # Entering the world adds orders on the second connection. All of them recorded
        # means the world connection was captured too.
        world_recorded = (not missing_orders and not missing_connections and
                          any(r.get('connections_ordered') and r.get('continued_connection') for r in decoded))
        # A lost idle adapter has no counters. Ignore it only when every game
        # connection was captured by another adapter.
        measured = [receipts.get(i, {}) for i in range(len(adapters))
                    if missing_connections or missing_orders or i not in idle_lost]
        stats_complete = all(
            r.get('capture_stats_status') == 'complete' and
            type(r.get('capture_dropped_packets')) is int and r['capture_dropped_packets'] >= 0
            for r in measured)
        dropped = sum(r['capture_dropped_packets'] for r in measured) if stats_complete else None
        if any(r.get('capture_stop_forced') for r in receipts.values()):
            errors.append({'code': 'capture_shutdown_forced'})
        if any(r.get('capture_dropped_packets', 0) for r in receipts.values()):
            errors.append({'code': 'capture_packet_loss'})
        if unsupported_connections:
            errors.append({'code': 'unsupported_game_connection', 'count': len(unsupported_connections)})
        if not getattr(owner, 'ipv6_inventory_complete', True):
            errors.append({'code': 'ipv6_inventory_unavailable'})
        if owner.pid is not None and reason in ('capture_limit', 'duration_limit'):
            errors.append({'code': reason})
        if missing_connections:
            errors.append({'code': 'owned_game_flow_not_captured', 'count': missing_connections})
        if missing_orders:
            errors.append({'code': 'ordered_connection_not_captured', 'count': missing_orders})
        gaps = sum(r.get('recovered', False) for r in results)
        if gaps:
            errors.append({'code': 'capture_data_gap', 'count': gaps})
        if reason == 'process_exited' and not results and not errors:
            if not totals['candidate_packets']:
                code = 'no_game_packets'
            elif not totals['persisted_packets']:
                code = 'no_owned_game_flow'
            else:
                code = 'no_exportable_game_flow'
            errors.append({'code': code})
        retry_before_game = owner.pid is None and reason != 'user_stopped'
        result = {'build': observation['build'], 'reason': reason, 'captures': results,
                  'complete': reason == 'process_exited' and bool(results) and all(r['ok'] for r in results) and not errors,
                  'errors': errors, 'adapter_count': len(adapters), 'uploaded': False,
                  'session_snapshots': len(secrets), 'capture_counts': totals,
                  'observed_owned_connections': len(owned_connections),
                  'uncaptured_owned_connections': missing_connections + missing_orders,
                  'unsupported_game_connections': len(unsupported_connections),
                  'capture_stats_status': 'complete' if stats_complete else 'unavailable',
                  'capture_dropped_packets': dropped,
                  'warnings': sorted(warnings),
                  'metadata_recorded': context is not None,
                  'locale_source': context.get('locale_source') if context else None,
                  'retry_before_game': retry_before_game}
        if session_dumps is not None:
            result['session_folder'] = output.name
            from .capture_quality import write_session_metadata
            try:
                if results:
                    write_session_metadata(session_dumps, result, observation, context)
                else:
                    result['quality_metadata_complete'] = True
            except (OSError, ValueError):
                result['quality_metadata_complete'] = False
        with (output / 'result.json').open('x') as f:
            json.dump(result, f, indent=2)
        emit('network_wait' if retry_before_game else 'saved' if result['complete'] else 'incomplete',
             files=sum(r['ok'] for r in results), records=sum(r.get('records', 0) for r in decoded), reason=reason, forever=is_forever(observation['build']), world_recorded=world_recorded,
             capture_stats_status=result['capture_stats_status'], errors=[e['code'] for e in errors])
        return result
