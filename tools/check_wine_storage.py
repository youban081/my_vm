"""Offline bounds checks. Sample bytes are never run by the host."""
import json
import secrets
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import apps
from analysis import Session,ROOT
from vault import Vault,APP
from gui_session import GuiSession
from packet_reader import PacketReader
import wine_app


def fake():
    data=bytearray(512)
    data[:2]=b'MZ'
    data[60]=64
    struct.pack_into('<4sHH12xHH',data,64,b'PE\0\0',0x8664,1,240,2)
    data[88:90]=b'\x0b\x02'
    data[156]=2
    return bytes(data)


def fake32():
    data=bytearray(512)
    data[:2]=b'MZ'
    data[60]=64
    struct.pack_into('<4sHH12xHH',data,64,b'PE\0\0',0x014c,1,224,2)
    data[88:90]=b'\x0b\x01'
    data[156]=2
    return bytes(data)


def entry(name,data=b''):
    return apps.ENTRY.pack(len(name),len(data))+name+data


class OfflineWine(unittest.TestCase):
    def test_stream_matches_wire_bytes_and_digest(self):
        for wow, code in ((False, fake()), (True, fake32())):
            for size in (0, 65535, 65536, 65537, 2 * 65536):
                state = entry(b'drive_c/') + entry(b'drive_c/a', bytes(size))
                # Build the reference independently of the streaming encoder.
                ref = struct.pack('<4sI', b'WIN2' if wow else b'WIN1', len(code)) + code + state
                parts, info = wine_app.bundle_parts(memoryview(code), memoryview(state), wow=wow)
                self.assertEqual(info, wine_app.descriptor(ref, wow=wow))
                reader = PacketReader(b'', *parts, b'')
                self.assertEqual(reader.size, len(ref))
                self.assertEqual(reader.read(0), b'')
                for i in range(0, len(ref), 65536):
                    self.assertEqual(reader.read(65536), ref[i:i+65536])
                self.assertEqual(reader.read(1), b'')
                with self.assertRaises(ValueError):
                    reader.read(-1)

    def test_streamed_vault_reopen_and_stale_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            v = Vault(Path(tmp) / 'vault')
            pw = secrets.token_urlsafe(24)
            v.unlock(pw, create=True)
            code = fake32()
            header = apps.LNX2.pack(b'WIN2', len(code), apps.new_identity())
            state = entry(b'drive_c/') + entry(b'drive_c/file', b'x' * 131073)
            v.put_app('x', header, payloads=(code, memoryview(state)))
            rev = v.items[APP + 'x'][0]
            v.lock()
            v.unlock(pw)
            try:
                self.assertEqual(v.get_app('x'), header + code + state)
                v.put_app('x', header, rev, payloads=(code, b''))
                with self.assertRaises(ValueError):
                    v.put_app('x', header, rev, payloads=(code, state))
                self.assertEqual(v.get_app('x'), header + code)
            finally:
                v.lock()

    def test_companion_short_or_grown_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'file'
            path.write_bytes(b'x' * 65537)
            before = path.stat()
            for size in (65536, 65538):
                path.write_bytes(b'x' * size)
                with path.open('rb') as f, self.assertRaises(ValueError):
                    wine_app._read_import(f, before, bytearray(), b'drive_c/file', False)

    def test_architecture_quotas_and_truncation(self):
        data=fake()
        self.assertEqual(wine_app.executable(data)['kind'],3)
        for pos,value in [(0,0),(60,255),(64,0),(68,0x4c),(70,0),(86,0),(87,32),(89,1),(156,0),(344,255)]:
            with self.assertRaises(ValueError):
                wine_app.executable(data[:pos]+bytes([value])+data[pos+1:])
        for length in range(368):
            with self.assertRaises(ValueError):wine_app.executable(data[:length])
        with self.assertRaises(ValueError):wine_app.executable(data.ljust(wine_app.CODE+1,b'0'))
        with self.assertRaises(ValueError):wine_app.bundle(data,bytes(wine_app.STATE+1))
        with self.assertRaises(ValueError):apps.describe(data)
        with self.assertRaises(ValueError):wine_app.descriptor(b'WIN1'+bytes([255])*4+data)

    def test_prefix_paths_and_targets(self):
        drive=entry(b'drive_c/')
        good=drive+entry(b'drive_c/My App/')+entry(b'drive_c/My App/test.exe',fake())
        self.assertEqual(wine_app.targets(good),['My App/test.exe'])
        self.assertEqual(wine_app.targets(drive+entry(b'drive_c/invalid.exe',b'MZ')),[])
        with self.assertRaises(ValueError):wine_app.check_prefix(good)
        for bad in [b'../escape',b'/absolute',b'drive_c/../X',b'drive_c/Windows/',b'drive_c/vm-INPUT.exe',
                    b'dosdevices/',b'drive_c/a//',b'drive_c/a\\b',b'drive_c/\x00',b'drive_c/\xff']:
            with self.assertRaises(ValueError):wine_app.targets(drive+entry(bad))
        huge=drive+entry(b'drive_c/file',bytes(wine_app.STATE))
        with self.assertRaises(ValueError):wine_app.targets(huge)

    def test_encrypted_import_and_no_host_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            v=Vault(Path(tmp)/'vault')
            pw=secrets.token_urlsafe(20)
            v.unlock(pw,create=True)
            p=Path(tmp)/'app.EXE'
            data=fake().ljust(wine_app.CODE,b'Z')
            p.write_bytes(data)
            with patch('subprocess.Popen',side_effect=AssertionError('host launch')):
                apps.install_path(v,p)
                other=p.with_name('link.exe')
                other.symlink_to(p)
                with self.assertRaises(OSError):apps.install_path(v,other)
                with self.assertRaises(ValueError):apps.AppRun(v,p.name,target='not-saved.exe')
                with self.assertRaises(ValueError):apps.AppRun(v,p.name,'cmd')
                with self.assertRaises(ValueError):apps.AppRun(v,p.name,egress={})
                with self.assertRaises(ValueError):Session(data=b'#!/bin/sh\nexit 0',profile=bytes(32),egress={'policy':bytes(20),'tunnel_fd':0})
            v.lock()
            v.unlock(pw)
            self.assertEqual(apps.load(v,p.name),(data,b''))
            v.remove(APP+p.name)
            self.assertEqual(p.read_bytes(),data)
            v.lock()

    def test_chunk_rejection(self):
        def receiver(*messages):
            g=GuiSession.__new__(GuiSession)
            g.wine=True
            g.channel=Mock()
            g.channel.recv.side_effect=messages
            g.expected_size=g.app_reply=None
            g.parts=bytearray()
            return g
        for n in (0,7,wine_app.OUTPUT+1):
            with self.assertRaises(ValueError):receiver(b'WOUT'+struct.pack('<I',n)).frame()
        h=b'WOUT'+struct.pack('<I',8)
        g=receiver(h,b'OUT1'+bytes(4),h)
        g.frame();g.frame()
        self.assertEqual(g.app_reply,b'OUT1'+bytes(4))
        with self.assertRaises(ValueError):g.frame()
        g=receiver(h,b'OUT1')
        g.frame()
        with self.assertRaises(ValueError):g.frame()

    def test_portable_files_are_explicit_and_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            v=Vault(root/'vault')
            v.unlock(secrets.token_urlsafe(20),create=True)
            exe,dll,ini,hidden=[root/x for x in ('원본.exe','math.dll','한글.ini','unselected')]
            exe.write_bytes(fake())
            dll.write_bytes(b'opaque-companion')
            ini.write_bytes(b'1')
            hidden.write_bytes(b'never-copy-this-file')
            with patch('subprocess.Popen',side_effect=AssertionError('host execution')):
                wine_app.install_files(v,[dll,exe,ini])
                code,state=apps.load(v,exe.name)
                self.assertEqual(code,fake())
                self.assertIn(b'math.dllopaque-companion',state)
                self.assertIn('한글.ini1'.encode(),state)
                self.assertNotIn(hidden.read_bytes(),state)
                self.assertEqual(apps.validate(state,True,wine=True),3)
                with self.assertRaises(FileExistsError):wine_app.install_files(v,[exe,dll])
                self.assertEqual(apps.load(v,exe.name),(code,state))
            v.lock()

    def test_portable_refusals_before_commit(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            vault=Mock(path=root/'private')
            exe,dll,case,bad,link,pipe,hard,large=[root/x for x in (
                'app.exe','m.dll','M.DLL','cmd:stream','sym','fifo','alias','huge.dat')]
            exe.write_bytes(fake())
            dll.write_bytes(b'synthetic')
            case.touch()
            bad.touch()
            link.symlink_to(dll)
            os.mkfifo(pipe)
            large.touch()
            with large.open('wb') as f:f.truncate(wine_app.COMPANIONS)
            hard.hardlink_to(case)
            for group in ([],[exe],[dll,case],[exe,exe],[exe,dll,dll],[exe,None],[exe,bad],
                          [exe,link],[exe,pipe],[exe,hard],[exe,root],[exe,large],
                          [exe,root/'another'/'input'],[exe]+[dll]*64):
                with self.assertRaises((ValueError,OSError)):wine_app.install_files(vault,group)
            hard.unlink()
            with self.assertRaises(ValueError):wine_app.install_files(vault,[exe,dll,case])
            vault.path=root
            with self.assertRaises(ValueError):wine_app.install_files(vault,[exe,dll])
            vault.put_app.assert_not_called()

    def test_unicode_and_wide_launch(self):
        path='한글 앱/테스트.exe'
        state=entry(b'drive_c/')+entry('drive_c/한글 앱/'.encode())+entry(('drive_c/'+path).encode(),fake())
        self.assertEqual(wine_app.targets(state),[path])
        identity=apps.new_identity()
        vault=Mock(items={APP+'a':('version',)})
        vault.get_app.return_value=apps.LNX2.pack(b'WIN1',len(fake()),identity)+fake()+state
        with patch('gui_session.GuiSession') as start:
            apps.AppRun(vault,'a',target=path,wide=True)
            profile=start.call_args.args[1]
            self.assertEqual(profile[32:],b':'+path.encode())
            self.assertEqual(len(profile),32+int.from_bytes(profile[28:32],'little'))
        for name in ('','../x','path/file','aux.dat','COM1.exe','NUL','LPT².exe','a.','a ',':','s*','x|y',
                     'c\\d','abc\u202edef','가'*74):
            with self.assertRaises(ValueError):wine_app.windows_name(name)
        self.assertEqual(wine_app.targets(entry(b'drive_c/')+entry(b'drive_c/AUX.exe',fake())),[])

    def test_state_sorting_and_validation(self):
        first=entry(b'drive_c/')
        a,b=entry(b'drive_c/a',b'x'),entry(b'drive_c/b',b'y')
        ordered=first+a+b
        self.assertIs(apps.normalize_gui(ordered,wine=True),ordered)
        self.assertEqual(apps.normalize_gui(first+b+a,wine=True),ordered)
        with self.assertRaises(ValueError):apps.normalize_gui(first+a+a,wine=True)

    def test_kernel_policy(self):
        info=json.loads((ROOT/'guest/analysis/wine-manifest.json').read_text())
        self.assertEqual(info['guest_mib'],168)
        self.assertEqual(wine_app.LIMIT,200*1024**2)
        self.assertFalse(info['network_device'] or info['inet'])
        checked=json.loads((ROOT/'docs/evidence/wine-compat/image.json').read_text())
        for k in ('guest_mib','kernel_sha256','initrd_sha256'):
            self.assertEqual(info[k],checked[k])
        self.assertEqual(info['files']['wine.sqfs'],checked['wine_sqfs_sha256'])
        self.assertIn('# CONFIG_NETDEVICES is not set',checked['kernel'])
        self.assertIn('# CONFIG_INET is not set',checked['kernel'])
        self.assertEqual(info['files']['usr/lib/locale/C.utf8/LC_CTYPE'],checked['locale_sha256'])
        policy=(ROOT/'guest/analysis/wine.config').read_text()
        self.assertNotIn('CONFIG_INET=y',policy)
        wow_info=json.loads((ROOT/'guest/analysis/wow-manifest.json').read_text())
        self.assertEqual(wow_info['guest_mib'],384)
        self.assertEqual(wine_app.WOW_LIMIT,480*1024**2)
        self.assertFalse(wow_info['network_device'] or wow_info['inet'])
        self.assertTrue(wow_info['ia32_emulation'])
        wow_checked=json.loads((ROOT/'docs/evidence/wow/image.json').read_text())
        for k in ('guest_mib','kernel_sha256','initrd_sha256'):
            self.assertEqual(wow_info[k],wow_checked[k])
        self.assertEqual(wow_info['files']['wow.sqfs'],wow_checked['wow_sqfs_sha256'])
        for req in ('# CONFIG_NETDEVICES is not set','# CONFIG_INET is not set','# CONFIG_SWAP is not set',
                    'CONFIG_IA32_EMULATION=y','# CONFIG_MODIFY_LDT_SYSCALL is not set'):
            self.assertIn(req,wow_checked['kernel'])

    def test_wow64_pe32_large_routing_and_separation(self):
        p32=fake32()
        p64=fake()
        with self.assertRaises(ValueError):wine_app.executable(p32)
        self.assertEqual(wine_app.executable(p32,wow=True)['kind'],4)
        self.assertEqual(wine_app.executable(p64,wow=True)['kind'],3)
        # Mismatched machine vs optional magic rejected even in WoW64 mode.
        bad=bytearray(p32);bad[89]=2
        with self.assertRaises(ValueError):wine_app.executable(bytes(bad),wow=True)
        # WIN1 and WIN2 bundles cannot cross modes.
        b1=wine_app.bundle(p64,b'')
        b2=wine_app.bundle(p32,b'',wow=True)
        self.assertEqual(wine_app.descriptor(b1)['kind'],3)
        self.assertEqual(wine_app.descriptor(b2,wow=True)['kind'],4)
        with self.assertRaises(ValueError):wine_app.descriptor(b1,wow=True)
        with self.assertRaises(ValueError):wine_app.descriptor(b2,wow=False)
        with self.assertRaises(ValueError):wine_app.bundle(p32,b'',wow=False)
        with self.assertRaises(ValueError):wine_app.executable(p32.ljust(wine_app.WOW_CODE+1,b'\0'),wow=True)
        # Small x64 stays WIN1 (168 MiB); 32-bit and >2 MiB x64 route to WIN2 (384 MiB).
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            v=Vault(root/'vault')
            v.unlock(secrets.token_urlsafe(20),create=True)
            small64=root/'small64.exe';small64.write_bytes(p64)
            app32=root/'app32.exe';app32.write_bytes(p32)
            large64=root/'large64.exe';large64.write_bytes(p64.ljust(wine_app.CODE+4096,b'\0'))
            dll32=root/'mod32.dll';dll32.write_bytes(b'dll32')
            with patch('subprocess.Popen',side_effect=AssertionError('host execution')):
                apps.install_path(v,small64)
                apps.install_path(v,app32)
                apps.install_path(v,large64)
                self.assertTrue(v.get_app(small64.name).startswith(b'WIN1'))
                self.assertTrue(v.get_app(app32.name).startswith(b'WIN2'))
                self.assertTrue(v.get_app(large64.name).startswith(b'WIN2'))
                # Small x64 portable stays WIN1 even when install_files(..., wow=True).
                small_p=root/'small_p.exe';small_p.write_bytes(p64)
                wine_app.install_files(v,[small_p,dll32],wow=True)
                self.assertTrue(v.get_app(small_p.name).startswith(b'WIN1'))
                # 32-bit portable routes to WIN2.
                port32=root/'port32.exe';port32.write_bytes(p32)
                wine_app.install_files(v,[port32,dll32],wow=True)
                self.assertTrue(v.get_app(port32.name).startswith(b'WIN2'))
                # Large companion (>3 MiB, <=48 MiB) routes x64 to WIN2.
                big_dat=root/'big.dat'
                with big_dat.open('wb') as f:f.truncate(wine_app.COMPANIONS+4096)
                large_p=root/'large_p.exe';large_p.write_bytes(p64)
                wine_app.install_files(v,[large_p,big_dat],wow=True)
                self.assertTrue(v.get_app(large_p.name).startswith(b'WIN2'))
                # Target discovery in WIN2 finds 32-bit EXEs, while WIN1 ignores them.
                st32=entry(b'drive_c/')+entry(b'drive_c/Program Files (x86)/')+entry(b'drive_c/Program Files (x86)/x.exe',p32)
                self.assertEqual(wine_app.targets(st32,wow=False),[])
                self.assertEqual(wine_app.targets(st32,wow=True),['Program Files (x86)/x.exe'])
                self.assertTrue(wine_app.has_pe32_target(st32))
            v.lock()
        # WOUT quota for WoW64 accepts >5 MiB up to WOW_OUTPUT and rejects WOW_OUTPUT+1.
        g=GuiSession.__new__(GuiSession)
        g.wine=True;g.wow=True;g.channel=Mock()
        g.expected_size=g.app_reply=None;g.parts=bytearray()
        g.channel.recv.return_value=b'WOUT'+struct.pack('<I',wine_app.WOW_OUTPUT)
        g.frame()
        self.assertEqual(g.expected_size,wine_app.WOW_OUTPUT)
        g.expected_size=None
        g.channel.recv.return_value=b'WOUT'+struct.pack('<I',wine_app.WOW_OUTPUT+1)
        with self.assertRaises(ValueError):g.frame()

    def test_recursive_folder_import_and_refusals(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v = Vault(root / 'vault')
            v.unlock(secrets.token_urlsafe(20), create=True)
            # 1. Small x64 nested folder stays on 168 MiB WIN1 automatically.
            small_dir = root / 'small_app'
            (small_dir / 'bin' / 'sub').mkdir(parents=True)
            (small_dir / 'app.exe').write_bytes(fake())
            (small_dir / 'bin' / 'helper.dll').write_bytes(b'helper-bytes')
            (small_dir / 'bin' / 'sub' / 'cfg.ini').write_bytes(b'k=v')
            with patch('subprocess.Popen', side_effect=AssertionError('host execution')):
                res = wine_app.install_folder(v, small_dir)
                self.assertFalse(res['wow'])
                self.assertEqual(res['files'], 3)
                self.assertEqual(res['dirs'], 2)
                self.assertTrue(v.get_app('app.exe').startswith(b'WIN1'))
                code, state = apps.load(v, 'app.exe')
                self.assertEqual(code, fake())
                self.assertIn(b'drive_c/bin/sub/cfg.ini', state)

            # 2. 32-bit nested folder with multiple top-level EXEs routes to 384 MiB WIN2.
            wow_dir = root / 'wow_app'
            (wow_dir / 'data').mkdir(parents=True)
            (wow_dir / 'main32.exe').write_bytes(fake32())
            (wow_dir / 'tool32.exe').write_bytes(fake32())
            (wow_dir / 'data' / 'asset.bin').write_bytes(b'asset32')
            self.assertEqual(wine_app.scan_folder_exes(wow_dir), ['main32.exe', 'tool32.exe'])
            with self.assertRaises(ValueError):
                wine_app.install_folder(v, wow_dir)
            res2 = wine_app.install_folder(v, wow_dir, main_name='main32.exe')
            self.assertTrue(res2['wow'])
            self.assertTrue(v.get_app('main32.exe').startswith(b'WIN2'))
            _, state2 = apps.load(v, 'main32.exe')
            self.assertIn('tool32.exe', wine_app.targets(state2, wow=True))

            # 3. Symlink, FIFO, reserved dir, and case-collision folders are rejected fail-closed.
            sym_dir = root / 'sym_app'
            sym_dir.mkdir()
            (sym_dir / 'a.exe').write_bytes(fake())
            (sym_dir / 'link.dll').symlink_to(small_dir / 'bin' / 'helper.dll')
            with self.assertRaises((ValueError, OSError)):
                wine_app.install_folder(v, sym_dir)

            fifo_dir = root / 'fifo_app'
            fifo_dir.mkdir()
            (fifo_dir / 'a.exe').write_bytes(fake())
            os.mkfifo(fifo_dir / 'pipe')
            with self.assertRaises(ValueError):
                wine_app.install_folder(v, fifo_dir)

            resv_dir = root / 'resv_app'
            (resv_dir / 'Windows').mkdir(parents=True)
            (resv_dir / 'a.exe').write_bytes(fake())
            with self.assertRaises(ValueError):
                wine_app.install_folder(v, resv_dir)

            v.lock()


if __name__=='__main__':unittest.main(verbosity=2)
