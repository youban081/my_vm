"""Bounded GUI pixel channel. No host X11/Wayland socket is passed to the guest."""
import json
import os
import re
import socket
import subprocess
import time

from analysis import ROOT, VM, describe
from packet_reader import PacketReader
import wine_app

WIDTH, HEIGHT = 480, 320
FRAME_BYTES = WIDTH * HEIGHT
CHUNK_BYTES = 65536


class GuiSession:
    def __init__(self, code, profile, *, wine=False, wow=False, wine_state=None):
        if wow:
            wine = True
        self.wine = wine
        self.wow = wow
        self.case = 'wow' if wow else ('wine' if wine else 'gui')
        self.expected_size = None
        self.parts = bytearray()
        if wine and (len(profile) > 253 or len(profile) != 32 + int.from_bytes(profile[28:32], 'little')):
            raise ValueError('Wine launch profile')
        if not 32 <= len(profile) <= 135200 or not profile.startswith(b'APP3'):
            raise ValueError('GUI profile quota')
        self.meta = json.loads((ROOT / f'guest/analysis/{self.case}-manifest.json').read_text())
        if wine_state is not None:
            if not wine:
                raise ValueError('Wine state requires Wine')
            parts, self.sample = wine_app.bundle_parts(code, wine_state, wow=wow)
            source = PacketReader(*parts)
        else:
            self.sample = wine_app.descriptor(code, wow=wow) if wine else describe(code, 1048576)
            source = PacketReader(code)
        self.started = time.monotonic()
        self.stopping = False
        self.app_reply = None
        self.frames = 0
        self.pending = False
        self.channel, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.channel.settimeout(15 if wow else 3)
        try:
            uid = os.getuid()
            clean_env = {
                'PATH': '/usr/bin:/bin',
                'LANG': 'C.UTF-8',
                'XDG_RUNTIME_DIR': f'/run/user/{uid}',
                'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus',
            }
            self.process = subprocess.Popen(
                [VM, 'secure-' + self.case],
                cwd=ROOT,
                env=clean_env,
                stdin=child,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            self.channel.sendall(b'BIN1' + source.size.to_bytes(4, 'little'))
            while chunk := source.read(CHUNK_BYTES):
                self.channel.sendall(chunk)
            self.channel.sendall(profile)
        except BaseException:
            self.channel.close()
            if hasattr(self, 'process'):
                self.process.kill()
                self.process.wait()
            raise
        finally:
            child.close()
        self.channel.setblocking(False)

    def frame(self):
        try:
            data = self.channel.recv(196609)
        except BlockingIOError:
            return None
        if self.wine and data:
            if self.app_reply is not None:
                raise ValueError('unexpected extra result')
            if self.expected_size is not None:
                want = min(CHUNK_BYTES, self.expected_size - len(self.parts))
                if len(data) != want:
                    raise ValueError('Wine result truncated')
                self.parts.extend(data)
                if len(self.parts) == self.expected_size:
                    self.app_reply, self.parts = self.parts, bytearray()
                return None
            if len(data) == 8 and data[:4] == b'WOUT':
                self.expected_size = int.from_bytes(data[4:], 'little')
                max_out = wine_app.WOW_OUTPUT if getattr(self, 'wow', False) else wine_app.OUTPUT
                if not 8 <= self.expected_size <= max_out:
                    raise ValueError('Wine result quota')
                return None
            if len(data) != FRAME_BYTES:
                raise ValueError('unexpected Wine packet')
        if len(data) == FRAME_BYTES:
            self.pending = True
            self.frames += 1
            return data
        if data.startswith(b'OUT1') and 8 <= len(data) <= 139272 and self.app_reply is None:
            self.app_reply = data
            return None
        if data:
            raise ValueError('GUI packet size or replay')
        return None

    def send(self, packet):
        if self.stopping or not self.pending or len(packet) != 4:
            return False
        try:
            sent = self.channel.send(packet)
        except OSError:
            self.stop()
            return False
        self.pending = False
        return sent == 4

    def stop(self):
        if self.stopping:
            return
        self.stopping = True
        try:
            self.channel.send(b'!')
        except OSError:
            pass

    def finish(self):
        try:
            while self.process.poll() is None and time.monotonic() - self.started < 625:
                progressed = False
                for _ in range(128):
                    before = (self.frames, self.expected_size, len(self.parts), self.app_reply is not None)
                    self.frame()
                    if self.pending:
                        self.send(bytes(4))
                    after = (self.frames, self.expected_size, len(self.parts), self.app_reply is not None)
                    if after == before:
                        break
                    progressed = True
                if not progressed:
                    time.sleep(0.01)
            out, err = self.process.communicate(timeout=3)
            self.raw = (out, err)
            # The reply is emitted before the manager's final disposal line.
            while self.app_reply is None:
                before = (self.frames, self.expected_size, len(self.parts))
                self.frame()
                if before == (self.frames, self.expected_size, len(self.parts)):
                    break
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()
            return {'status': 'incomplete'}
        finally:
            self.channel.close()
        return self._verify_output(out, err)

    def _verify_output(self, out, err):
        try:
            lines = out.decode('ascii').splitlines()
            errors = err.decode('ascii').splitlines()
            expected_input = (
                f"INPUT verified: sha256={self.sample['sha256']}"
                f" bytes={self.sample['bytes']} kind={self.sample['kind']}"
            )
            if len(out) + len(err) > 4096 or self.process.returncode or self.stopping or not self.app_reply:
                raise ValueError('GUI incomplete')
            expected_ready = f'WORKER OS policies verified: namespaces, seccomp, cgroup limits; case={self.case}'
            expected_disposed = f'SESSION disposed: key wiped, encrypted overlay retired, worker cgroup empty; case={self.case}'
            if len(lines) != 4 or lines[0] != expected_ready or lines[1] != expected_input or lines[-1] != expected_disposed:
                raise ValueError('GUI disposal proof')
            if not re.fullmatch(r'FILE disk: reads=[1-9][0-9]{0,2} writes=[1-9][0-9]{0,2} blocks=[1-9][0-9]? id=1', lines[2]):
                raise ValueError('disk proof')
            probe_sha = json.loads((ROOT / 'guest/analysis/manifest.json').read_text())['probe_sha256']
            expected_img = f"A4_IMAGE {self.meta['kernel_sha256']} {self.meta['initrd_sha256']} {probe_sha}"
            if len(errors) != 3 or errors[0] != expected_img:
                raise ValueError('image proof')
            peak = re.fullmatch(r'RESOURCE measured: worker_peak_bytes=([1-9][0-9]{0,9}); case=' + self.case, errors[1])
            limit = wine_app.WOW_LIMIT if self.wow else (wine_app.LIMIT if self.wine else 128 * 1024**2)
            if not peak or int(peak[1]) > limit:
                raise ValueError('GUI memory proof')
            if not re.fullmatch(r'A4_VALID(?: (?:0|[1-9][0-9]{0,8})){36}', errors[2]):
                raise ValueError('GUI event proof')
            values = [int(n) for n in errors[2].split()[1:]][1::2]
            if values[:3] != [2604, self.sample['kind'], self.sample['bytes']]:
                raise ValueError('GUI input proof')
            status = values[4]
            return {
                'status': 'complete',
                'input': self.sample,
                'host': {
                    'disposal': 'confirmed',
                    'worker_peak_bytes': int(peak[1]),
                    'elapsed_ms': round((time.monotonic() - self.started) * 1000),
                },
                'guest': {
                    'exit_code': status if status < 256 else None,
                    'signal': status - 256 if status > 256 else None,
                },
            }
        except (ValueError, KeyError, IndexError, UnicodeError):
            return {'status': 'incomplete'}
