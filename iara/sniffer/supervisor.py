"""Run capture sessions one after another until the user closes the app."""
from pathlib import Path
import shutil
import time

# These conditions can end on their own while the app stays open.
TEMPORARY = {'capture_adapter_unavailable', 'capture_adapter_query_failed',
             'insufficient_capture_disk', 'client_changed_during_capture'}


def supervise(wow, captures, stop, notify, *, dumps=None, session=None):
    if session is None:
        from .automatic import run_session
        session = run_session
    delay, client_changed, unused = 2, False, None
    while not stop.is_set():
        began = time.monotonic()
        try:
            result = session(wow, captures, stop, notify, dumps=dumps)
        except (ValueError, OSError) as exc:
            # A game update replaces Wow.exe, which can be unreadable for a while.
            code = str(exc)
            if code not in TEMPORARY and (not client_changed or code == 'unsupported_build'):
                raise
            notify({'state': 'network_wait', 'errors': [code if code in TEMPORARY else 'client_changed']})
        else:
            if stop.is_set():
                return result
            client_changed = result['reason'] == 'client_changed'
            if result.get('retry_before_game'):
                # Keep only the latest diagnostics of sessions that never saw the game.
                if unused is not None:
                    shutil.rmtree(Path(captures)/unused, ignore_errors=True)
                unused = result.get('session_folder')
            elif result['reason'] == 'process_exited':
                delay = 2
                if stop.wait(1):
                    return result
                continue
            # After any other end the game may still be open. A new session
            # records every connection opened from now on.
        if time.monotonic()-began > 60:
            delay = 2
        if stop.wait(delay):
            return
        delay = min(30, delay * 2)
