"""Fixed diagnostics and single-file guest sessions. The report receives only validated decimal fields."""
from datetime import datetime, timezone
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

WIDTH, HEIGHT = 160, 96
CHANNELS = tuple(bytes(((i >> shift) & mask) * 255 // mask for i in range(256))
                 for shift, mask in [(5, 7), (2, 7), (0, 3)])


def rgb(pixels):
    if len(pixels) != WIDTH * HEIGHT:
        raise ValueError('bad frame length')
    data = bytearray(len(pixels)*3)
    for i, table in enumerate(CHANNELS):
        data[i::3] = pixels.translate(table)
    return bytes(data)


def point(x, y, w, h):
    if min(w, h) <= 0:
        return None
    scale = min(w/WIDTH, h/HEIGHT)
    px = (x - (w-WIDTH*scale)/2) / scale
    py = (y - (h-HEIGHT*scale)/2) / scale
    if 0 <= px < WIDTH and 0 <= py < HEIGHT:
        return int(px), int(py)
    return None


ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / 'target/release/vmctl'
REPORTS = ROOT / '.state/reports'
READY = 'WORKER OS policies verified: namespaces, seccomp, cgroup limits; case=analysis'
READY_SIM = 'WORKER OS policies verified: namespaces, seccomp, cgroup limits; case=sim'
READY_EGRESS = 'WORKER OS policies verified: namespaces, seccomp, cgroup limits; case=egress'
DISPOSED = 'SESSION disposed: key wiped, encrypted overlay retired, worker cgroup empty; case=analysis'
DISPOSED_SIM = 'SESSION disposed: key wiped, encrypted overlay retired, worker cgroup empty; case=sim'
DISPOSED_EGRESS = 'SESSION disposed: key wiped, encrypted overlay retired, worker cgroup empty; case=egress'
KINDS = ('ubuntu', 'dash', 'create', 'append', 'decoy', 'exit', 'rss_kib', 'unlink', 'socket_errno', 'end')
LABELS = ('Ubuntu 사용자 공간 확인', 'dash 자식 프로세스 확인', '파일 생성 확인', '파일 추가 쓰기 확인',
          '미끼 값과 일치하는 기록 확인', '정상 종료 확인', '프로세스 최대 RSS', '관찰기가 임시 파일 삭제',
          '관찰기의 IPv4 소켓 생성 거부', '이벤트 수 확인')


FILE_KINDS = ('ubuntu','kind','bytes','pid','status','rss_kib','user_us','sys_us',
              'entries','fs_writes','fs_deletes','decoy_flag','reaped',
              'spawns','execs','file_ops','net_ops','end')
FILE_LABELS = ('Ubuntu 사용자 공간', '실행 방식', '전달한 파일', '게스트 프로세스', '종료 결과',
               '프로세스 최대 RSS', '사용자 CPU 시간', '커널 CPU 시간', '종료 후 /tmp 항목',
               'OverlayFS 쓰기·생성', 'OverlayFS 삭제(whiteout)', '미끼 파일(/decoy) 감시',
               '잔여 백그라운드 프로세스 회수', '실시간 프로세스 분기(ptrace)',
               '실시간 execve 호출(ptrace)', '실시간 파일 쓰기 시스콜(ptrace)',
               '실시간 네트워크 시스콜(ptrace)', '이벤트 수')
FORMATS = {1:'POSIX sh', 2:'Linux x86-64 ELF'}


def describe(data,limit=65536):
    if not 10 <= len(data) <= limit:
        raise ValueError('input length')
    if data.startswith(b'#!/bin/sh\n') and b'\0' not in data:
        kind = 1
    elif (len(data) >= 64 and data.startswith(b'\x7fELF\x02\x01\x01') and
          data[16] in (2,3) and data[17:20] == b'\0>\0'):
        kind = 2
    else:
        raise ValueError('input format')
    return {'kind': kind, 'type': FORMATS[kind], 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def snapshot(path,limit=65536,*,validator=describe):
    path = Path(path)
    if path.resolve().is_relative_to((ROOT/'.state').resolve()):
        raise ValueError('internal state')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 10 <= st.st_size <= limit:
            raise ValueError('invalid input')
        data = f.read(limit+1)
        if len(data) != st.st_size:
            raise ValueError('input changed')
    validator(data,limit)
    return data


def metadata():
    root = ROOT / 'guest/analysis'
    m = json.loads((root / 'manifest.json').read_text())
    probe = (root / 'probe.sh').read_bytes()
    if (len(probe) != m['probe_bytes'] or hashlib.sha256(probe).hexdigest() != m['probe_sha256']
            or m['guest_mib'] != 18 or m.get('net_guest_mib') != 24
            or not re.fullmatch(r'[0-9a-f]{64}', m.get('net_kernel_sha256', ''))):
        raise ValueError('fixture mismatch')
    return m


def decode(stdout, stderr, meta, sample=None, mock_net=False, egress=False):
    if mock_net and egress:
        raise ValueError('mock-net and egress are mutually exclusive')
    if (mock_net or egress) and not sample:
        raise ValueError('network mode requires file or app input')
    host_lines = stdout.splitlines()
    has_net = mock_net or egress
    expected_ready = READY_EGRESS if egress else (READY_SIM if mock_net else READY)
    expected_disposed = DISPOSED_EGRESS if egress else (DISPOSED_SIM if mock_net else DISPOSED)
    expected_count = 5 if has_net else (4 if sample else 3)
    if (len(stdout) + len(stderr) > 2048 or len(host_lines) != expected_count
            or host_lines[0] != expected_ready or host_lines[-1] != expected_disposed):
        raise ValueError('missing host proof')
    netsim = None
    egress_stats = None
    if mock_net:
        m = re.fullmatch(
            r'NETSIM verified: tx=([0-9]{1,4}) rx=([0-9]{1,4}) dns=([0-9]{1,4}) http=([0-9]{1,4}) '
            r'icmp=([0-9]{1,4}) arp=([0-9]{1,4}) blocked_ext=([0-9]{1,4}) blocked_v6=([0-9]{1,4}) '
            r'dropped=([0-9]{1,4}) flood=([01]) peak_bytes=([0-9]{1,10})',
            host_lines[1],
        )
        if not m:
            raise ValueError('missing mock-net proof')
        vals = [int(x) for x in m.groups()]
        if vals[0] > 128 or vals[10] > 32 * 1024**2:
            raise ValueError('mock-net quota exceeded')
        netsim = dict(tx=vals[0], rx=vals[1], dns=vals[2], http=vals[3], icmp=vals[4],
                      arp=vals[5], blocked_ext=vals[6], blocked_v6=vals[7], dropped=vals[8],
                      flood=bool(vals[9]), peak_bytes=vals[10])
    elif egress:
        m = re.fullmatch(
            r'EGRESS verified: tx=([0-9]{1,4}) rx=([0-9]{1,4}) dns=([0-9]{1,4}) tcp=([0-9]{1,4}) '
            r'blocked_private=([0-9]{1,4}) blocked_policy=([0-9]{1,4}) blocked_v6=([0-9]{1,4}) '
            r'dropped=([0-9]{1,4}) killed=([01]) peak_bytes=([0-9]{1,10})',
            host_lines[1],
        )
        if not m:
            raise ValueError('missing egress proof')
        vals = [int(x) for x in m.groups()]
        if vals[0] > 256 or vals[8] != 0 or vals[9] > 32 * 1024**2:
            raise ValueError('egress kill-switch or quota violation')
        egress_stats = dict(tx=vals[0], rx=vals[1], dns=vals[2], tcp=vals[3],
                            blocked_private=vals[4], blocked_policy=vals[5],
                            blocked_v6=vals[6], dropped=vals[7], killed=bool(vals[8]),
                            peak_bytes=vals[9])
    if sample:
        expected = f"INPUT verified: sha256={sample['sha256']} bytes={sample['bytes']} kind={sample['kind']}"
        if host_lines[2 if has_net else 1] != expected:
            raise ValueError('file mismatch')
        pattern = r'FILE disk: reads=([1-9][0-9]{0,2}) writes=([1-9][0-9]{0,2}) blocks=([1-9][0-9]?) id=1'
    else:
        pattern = r'DISK verified: reads=([1-9][0-9]{0,2}) writes=([1-9][0-9]{0,2}) blocks=([1-9][0-9]?) probe=1 frames=([1-9][0-9]{0,3}) id=1'
    disk = re.fullmatch(pattern,host_lines[-2])
    if not disk:
        raise ValueError('missing device proof')
    reads, writes, blocks = map(int,disk.groups()[:3])
    frames = 0 if sample else int(disk[4])
    if (reads < 3 or reads + writes > 256 or not 2 <= blocks <= min(64, writes)
            or (not sample and not 3 <= frames <= 2048)):
        raise ValueError('disk verification missing')
    lines = stderr.splitlines()
    kernel_key = 'net_kernel_sha256' if has_net else 'kernel_sha256'
    case_name = 'egress' if egress else ('sim' if mock_net else 'analysis')
    if len(lines) != 3 or lines[0] != f"A4_IMAGE {meta[kernel_key]} {meta['initrd_sha256']} {meta['probe_sha256']}":
        raise ValueError('image mismatch')
    peak = re.fullmatch(rf'RESOURCE measured: worker_peak_bytes=([1-9][0-9]{{0,9}}); case={case_name}', lines[1])
    expected_nums = 36 if sample else 20
    if not peak or not re.fullmatch(rf'A4_VALID(?: (?:0|[1-9][0-9]{{0,7}})){{{expected_nums}}}', lines[2]):
        raise ValueError('unvalidated results')
    fields = [int(x) for x in lines[2].split()[1:]]
    stamps, values = fields[::2], fields[1::2]
    if not 0 < int(peak[1]) <= 128*1024**2 or stamps != sorted(stamps) or stamps[-1] > 10_000_000:
        raise ValueError('out of bounds')
    if sample:
        (ubuntu, kind, size, pid, status, rss, user, system, count,
         fs_writes, fs_deletes, decoy_flag, reaped,
         spawns, execs, file_ops, net_ops, end) = values
        if (ubuntu != 2604 or kind != sample['kind'] or size != sample['bytes'] or end != 18
                or not 2<=pid<=4194304 or status==256 or status>320 or rss>16384
                or max(user,system)>10_000_000 or count>32 or fs_writes>256 or fs_deletes>256
                or decoy_flag>3 or reaped>64 or spawns>256 or execs>256
                or file_ops>1024 or net_ops>1024):
            raise ValueError('inconsistent guest data')
        signals = []
        if fs_writes:
            signals.append('filesystem_writes')
        if fs_deletes:
            signals.append('filesystem_deletes')
        if decoy_flag & 1:
            signals.append('decoy_content_copied')
        if decoy_flag & 2:
            signals.append('decoy_modified_or_deleted')
        if reaped:
            signals.append('background_processes_reaped')
        if spawns:
            signals.append('process_spawned')
        if execs:
            signals.append('child_exec_observed')
        if file_ops:
            signals.append('file_write_syscall')
        if net_ops:
            signals.append('network_syscall_attempted')
        if netsim is not None:
            if netsim['dns']:
                signals.append('mock_dns_query')
            if netsim['http']:
                signals.append('mock_http_request')
            if netsim['blocked_ext']:
                signals.append('external_network_blocked')
            if netsim['blocked_v6']:
                signals.append('ipv6_blocked')
            if netsim['flood']:
                signals.append('network_flood_throttled')
        if egress_stats is not None:
            if egress_stats['dns']:
                signals.append('egress_dns_query')
            if egress_stats['tcp']:
                signals.append('egress_tcp_forwarded')
            if egress_stats['blocked_private']:
                signals.append('egress_private_blocked')
            if egress_stats['blocked_policy']:
                signals.append('egress_policy_blocked')
            if egress_stats['blocked_v6']:
                signals.append('egress_ipv6_blocked')
        parts = [f"{exit_text(status)} · /tmp {count}개 · 쓰기 {fs_writes} · 삭제 {fs_deletes}"]
        if spawns or execs or net_ops:
            parts.append(f'실시간 추적 분기 {spawns} · exec {execs} · 넷 {net_ops}')
        if decoy_flag:
            parts.append('미끼(/decoy) 정황 감지')
        if reaped:
            parts.append(f'백그라운드 {reaped}개 회수')
        if netsim is not None:
            parts.append(f"모의망 DNS {netsim['dns']} · HTTP {netsim['http']} · 외부차단 {netsim['blocked_ext']}")
        if egress_stats is not None:
            parts.append(f"전용출구 DNS {egress_stats['dns']} · TCP {egress_stats['tcp']} · 사설차단 {egress_stats['blocked_private']}")
        reason = ' · '.join(parts) + '. 관찰 지표는 제한된 환경의 정황이며 안전성을 판정하지 않습니다.'
        host_info = {
            'guest_mib': meta['net_guest_mib'] if has_net else meta['guest_mib'],
            'worker_peak_bytes': int(peak[1]),
            'network_device': bool(has_net),
            'network_mode': 'dedicated-egress' if egress else ('isolated-mock-net' if mock_net else 'offline'),
            'disposal': 'confirmed',
            'isolation': {'identity_isolated': True, 'cpuid_sanitized': True,
                          'worker_netns_verified': True, 'external_devices_blocked': True},
            'disk': {'device': 'virtio-blk', 'reads': reads, 'writes': writes,
                     'authenticated_writes': writes, 'distinct_blocks': blocks},
        }
        if netsim is not None:
            host_info['netsim'] = netsim
        if egress_stats is not None:
            host_info['egress'] = egress_stats
        return {
            'schema': 2,
            'scenario': 'linux-app-egress-v1' if egress else ('linux-file-mock-net-v1' if mock_net else 'linux-file-v1'),
            'status': 'complete',
            'input': sample,
            'image': {'kernel_sha256': meta[kernel_key], 'initrd_sha256': meta['initrd_sha256']},
            'host': host_info,
            'guest':{'source':'untrusted guest observer', 'missing_expected_events':0,
                     'exit_code':status if status<256 else None,
                     'signal':status-256 if status>256 else None,
                     'behavior': {'fs_writes': fs_writes, 'fs_deletes': fs_deletes,
                                  'decoy_copied': bool(decoy_flag & 1),
                                  'decoy_altered': bool(decoy_flag & 2),
                                  'reaped_descendants': reaped,
                                  'spawns': spawns, 'execs': execs,
                                  'file_ops': file_ops, 'net_ops': net_ops},
                     'processes':[{'pid':1,'name':'init'},{'pid':pid,'parent':1,'name':'dash' if kind==1 else 'sample'}],
                     'events':[{'seq':i+1,'boot_us':t,'kind':k,'value':v}
                               for i,(t,k,v) in enumerate(zip(stamps,FILE_KINDS,values,strict=True))]},
            'assessment':{'verdict':'unknown','signals':signals,'reason':reason}}
    pid, rss, err = values[1], values[6], values[8]
    if (stamps != sorted(stamps) or stamps[-1] > 10_000_000
            or values != [2604, pid, 5, 9, 1, pid, rss, 2, err, 10]
            or not 2 <= pid <= 4194304 or rss > 16384 or err not in (38, 97)):
        raise ValueError('inconsistent results')
    return {
        'schema': 1, 'status': 'complete', 'scenario': 'ubuntu-dash-v1',
        'image': {k: meta[k] for k in ('kernel_sha256', 'initrd_sha256', 'kernel_bytes', 'initrd_bytes')},
        'input': {'name': 'probe.sh', 'type': 'fixed POSIX shell script',
                  'sha256': meta['probe_sha256'], 'bytes': meta['probe_bytes']},
        'host': {'worker_peak_bytes': int(peak[1]), 'guest_mib': meta['guest_mib'], 'vcpus': 1,
                 'worker_max_mib': 128, 'swap_bytes': 0, 'network_device': False,
                 'isolation': {'identity_isolated': True, 'cpuid_sanitized': True,
                               'worker_netns_verified': True, 'external_devices_blocked': True},
                 'policy': 'namespaces, seccomp, cgroup verified', 'disposal': 'confirmed',
                 'disk': {'device':'virtio-blk', 'capacity_bytes':262144, 'block_bytes':4096,
                          'reads':reads, 'writes':writes, 'distinct_blocks':blocks, 'probe_readback':True,
                          'authenticated_writes':writes},
                 'display': {'width': WIDTH, 'height': HEIGHT, 'frames': frames,
                             'key_feedback': True, 'click_feedback': True},
                 'disposal_scope': 'worker group empty, encrypted overlay retired, key wiped'},
        'guest': {'source': 'untrusted guest observer',
                  'filesystem': {'root':'overlay', 'upper':'ext2', 'checks':['pristine','lower_readonly','create','copy_up','rename','whiteout','lower_unchanged','syncfs']}, 'missing_expected_events': 0,
                  'processes': [{'pid': 1, 'name': 'init'}, {'pid': pid, 'parent': 1, 'name': 'dash'}],
                  'events': [{'seq': i+1, 'boot_us': t, 'kind': k, 'value': v}
                             for i, (t, k, v) in enumerate(zip(stamps, KINDS, values, strict=True))]},
        'assessment': {'verdict': 'expected_fixture_behavior', 'evidence_seq': [3, 4, 5, 8, 9],
                       'reason': '합성 파일이 5바이트에서 9바이트로 늘었고 미끼 값과 일치하는 기록이 생성됐습니다.',
                       'limits': '고정 시나리오의 체크포인트만 확인했습니다. 미끼 값 일치는 읽기 정황이며 안전성 판정은 하지 않습니다.'}
    }


def failure(disposed=False, stopped=False):
    return {'schema': 1, 'scenario': 'ubuntu-dash-v1', 'status': 'cancelled' if stopped else 'incomplete',
            'host': {'disposal': 'confirmed' if disposed else 'unknown'},
            'guest': {'missing_expected_events': 'unknown', 'events': []},
            'assessment': {'verdict': 'unknown', 'reason': '실행 또는 검증 미완료로 판정을 보류했습니다.'}}


class Session:
    def __init__(self, live=False, data=None, *, profile=None, mock_net=False, egress=None):
        self.app_reply = None
        self.app = profile is not None
        self.mock_net = bool(mock_net)
        self.egress = egress is not None
        if self.mock_net and (live or self.app or self.egress or data is None):
            raise ValueError('mock-net requires disposable file input only')
        if self.egress:
            raise ValueError('internet egress disabled')
        if self.app and (data is None or not 32 <= len(profile) <= 36896):
            raise ValueError('app profile')
        if live and data is not None:
            raise ValueError('separate file and display channels')
        self.sample = describe(data) if data is not None else None
        self.started = time.monotonic()
        self.meta = metadata()
        self.channel = None
        self.stopping = False
        self.frames = 0
        endpoint = None
        if live or self.sample:
            self.channel, endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.channel.setblocking(False)
        try:
            if self.sample and self.channel.send(data)!=len(data):
                raise OSError('file transfer failed')
            mode = ('secure-sim' if self.mock_net else
                    'secure-file' if self.sample else
                    'secure-display' if live else 'secure-analyze')
            if self.app:
                if self.channel.send(profile) != len(profile):
                    raise OSError('profile transfer failed')
                mode = 'secure-app'
            uid = os.getuid()
            clean_env = {
                'PATH': '/usr/bin:/bin',
                'LANG': 'C.UTF-8',
                'XDG_RUNTIME_DIR': f'/run/user/{uid}',
                'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus',
            }
            self.process = subprocess.Popen([VM, mode],
                                            cwd=ROOT, env=clean_env, stdin=endpoint or subprocess.PIPE,
                                            start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError:
            if self.channel:
                self.channel.close()
            raise
        finally:
            if endpoint:
                endpoint.close()

    def frame(self):
        if self.sample or not self.channel or self.stopping:
            return None
        try:
            frame = self.channel.recv(WIDTH * HEIGHT + 1)
        except BlockingIOError:
            return None
        if not frame:
            return None
        if len(frame) != WIDTH * HEIGHT:
            raise ValueError('invalid received frame')
        self.frames += 1
        return frame

    def send(self, message):
        if self.channel and not self.stopping:
            try:
                return self.channel.send(message) == len(message)
            except OSError:
                self.stop()
        return False

    def stop(self):
        if not self.stopping:
            self.stopping = True
            if self.process.poll() is not None:
                return
            try:
                if self.channel:
                    self.channel.send(b'!')
                else:
                    self.process.stdin.write(b'!')
                    self.process.stdin.flush()
            except OSError:
                if self.channel:
                    self.channel.close()

    def failed(self, disposed=False, stopped=False):
        r = failure(disposed,stopped)
        if self.sample:
            r.update(schema=2, scenario='linux-file-v1',input=self.sample)
        return r

    def finish(self):
        try:
            out, err = self.process.communicate(timeout=67 if self.channel else 35)
            if self.app and not self.stopping and not self.process.returncode:
                try:
                    self.app_reply = self.channel.recv(40969)
                except OSError:
                    self.app_reply = None
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            return self.failed()
        finally:
            if self.channel:
                self.channel.close()
        expected_disposed = DISPOSED_EGRESS if self.egress else (DISPOSED_SIM if self.mock_net else DISPOSED)
        disposed = expected_disposed.encode() in out.splitlines()
        if self.process.returncode or (self.app and (self.stopping or not self.app_reply)):
            return self.failed(disposed, self.stopping and b'analysis cancelled' in err)
        try:
            report = decode(out.decode('ascii'), err.decode('ascii'), self.meta, self.sample, self.mock_net, self.egress)
        except ValueError:
            return self.failed(disposed)
        report['host']['elapsed_ms'] = round(1000 * (time.monotonic() - self.started))
        return report


def save(report):
    REPORTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        dfd = os.open(REPORTS, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise PermissionError('private report directory required') from exc
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise PermissionError('private report directory required')
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        name = stamp + '.json'
        data = json.dumps(dict(report, recorded_utc=stamp), indent=2, ensure_ascii=False) + '\n'
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(dfd)
        return REPORTS / name
    finally:
        os.close(dfd)


def _tr(key, **kwargs):
    try:
        from i18n import tr
    except ImportError:
        from tools.i18n import tr
    return tr(key, **kwargs)


def exit_text(value):
    return _tr('apps.finish_code', code=value) if value < 256 else _tr('apps.finish_sig', sig=value - 256)


def detail(event):
    v = event['value']
    if event['kind']=='kind':
        return FORMATS[v]
    if event['kind']=='decoy_flag':
        return _tr(f'ev.decoy.{v}')
    return {'status':exit_text(v), 'pid':f'PID {v}', 'bytes':f'{v:,} B',
            'entries':_tr('ev.unit.items', v=v),'fs_writes':_tr('ev.unit.ops', v=v),
            'fs_deletes':_tr('ev.unit.ops', v=v),'reaped':_tr('ev.unit.items', v=v),
            'spawns':_tr('ev.unit.ops', v=v),'execs':_tr('ev.unit.ops', v=v),
            'file_ops':_tr('ev.unit.ops', v=v),'net_ops':_tr('ev.unit.ops', v=v),
            'user_us':f'{v:,} µs','sys_us':f'{v:,} µs','ubuntu': '26.04 LTS', 'dash': f'PID {v}', 'create': f'{v} B', 'append': f'{v} B',
            'decoy': _tr('ev.decoy_val'), 'exit': f'PID {v}', 'rss_kib': f'{v:,} KiB', 'unlink': _tr('ev.unit.items', v=v),
            'socket_errno': f'errno {v}', 'end': f'{v} / {v}'}[event['kind']]


def main():
    parser = argparse.ArgumentParser(description='고정 Ubuntu 분석 시나리오')
    parser.add_argument('--file', type=Path, help='격리 시험 장비용 · #!/bin/sh 또는 x86-64 ELF · 최대 64 KiB')
    parser.add_argument('--mock-net', action='store_true', help='일회성 파일 분석에 격리된 모의망(DNS/HTTP) 사용')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    try:
        if args.mock_net and not args.file:
            raise ValueError('mock-net requires --file')
        data = snapshot(args.file) if args.file else None
        session = Session(data=data, mock_net=args.mock_net)
        try:
            while session.process.poll() is None:
                time.sleep(.02)
        except KeyboardInterrupt:
            session.stop()
        report = session.finish()
    except (ValueError, OSError, KeyError):
        if args.file:
            print('파일을 읽거나 격리 환경을 시작할 수 없습니다. 형식과 크기를 확인하세요.', file=sys.stderr)
            return 1
        report = failure()
    path = save(report)
    if args.json:
        print(path.read_text(), end='')
    else:
        labels = FILE_LABELS if args.file else LABELS
        print('Ubuntu 26.04 LTS  / ', report.get('input',{}).get('type','—'), report['status'])
        for e in report['guest']['events']:
            print(f"{e['boot_us']/1000:8.3f} ms   {labels[e['seq']-1]}   {detail(e)}")
        if args.file:
            print('SHA-256',report['input']['sha256'])
        elif 'disk' in report['host']:
            print('루트 쓰기 격리   ·   암호화 저장 및 재읽기 확인   ·   화면과 키·클릭 응답 확인')
        print(report['assessment']['reason'])
        print('폐기 상태', report['host']['disposal'], '  ·  보고서', path)
    return 0 if report['status'] == 'complete' else 1


if __name__ == '__main__':
    sys.exit(main())
