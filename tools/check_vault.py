"""Tests run with the same distribution Python and crypto provider as the GTK client."""
from pathlib import Path
import os
import secrets
import stat
import tempfile
import unittest
from unittest.mock import patch
from vault import Vault, InvalidTag, CHUNK, MAX_SIZE, INDEX


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root/'folder'
        self.v = Vault(self.folder)
        self.addCleanup(self.v.lock)
        self.password = secrets.token_urlsafe(20)
        self.v.unlock(self.password,create=True)

    def test_roundtrip_sizes_names_and_permissions(self):
        for n in (0,1,CHUNK-1,CHUNK,CHUNK+1,CHUNK*3):
            path=self.root/f'개인 문서 {n}.dat'
            path.write_bytes(os.urandom(n))
            self.v.add(path)
            out=self.root/f'out-{n}'
            self.v.export(path.name,out)
            self.assertEqual(out.read_bytes(),path.read_bytes())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode),0o700)
        self.assertTrue(all(stat.S_IMODE(p.stat().st_mode)==0o600 for p in self.folder.iterdir()))

    def test_lock_and_reopen(self):
        name='private-name.txt'
        self.v.save_note(name,'private-body')
        self.v.lock()
        self.assertFalse(self.v.items)
        with self.assertRaises(PermissionError):
            self.v.read_small(name)
        for f in self.folder.iterdir():
            self.assertNotIn('private',f.name)
            self.assertNotIn(b'private',f.read_bytes())
            self.assertNotIn(self.password.encode(),f.read_bytes())
        v=Vault(self.folder)
        with self.assertRaises(InvalidTag):
            v.unlock(self.password+'x')
        self.assertIsNone(v.key)
        v.unlock(self.password)
        try:
            self.assertEqual(v.read_small(name),b'private-body')
            v.save_note(name,'changed',replace=True)
            self.assertEqual(v.read_small(name),b'changed')
            v.remove(name)
        finally:
            v.lock()
        self.v.unlock(self.password)
        self.assertFalse(self.v.items)

    def test_create_cannot_overwrite_or_unlock_concurrently(self):
        other=Vault(self.folder)
        with self.assertRaises(BlockingIOError):
            other.unlock(self.password)
        self.v.lock()
        with self.assertRaises(FileExistsError):
            other.unlock(self.password,create=True)
        with self.assertRaises(ValueError):
            other.unlock('short')
        self.v.unlock(self.password)

    def test_tamper_and_truncation_fail_closed(self):
        self.v.save_note('x.txt','text')
        path=self.folder/self.v.items['x.txt'][0]
        data=path.read_bytes()
        for bad in [bytes([data[0]^1])+data[1:], data[:-1], data+b'x']:
            path.write_bytes(bad)
            with self.assertRaises((InvalidTag,ValueError)):
                self.v.export('x.txt',self.root/'copy')
            self.assertFalse((self.root/'copy').exists())
        path.write_bytes(data)
        self.v.lock()
        index=self.folder/INDEX
        index.write_bytes(index.read_bytes()[:-1])
        with self.assertRaises(InvalidTag):
            self.v.unlock(self.password)
        self.assertIsNone(self.v.lock_fd)

    def test_swapped_chunks_and_duplicates(self):
        path=self.root/'binary'
        path.write_bytes(os.urandom(CHUNK*2))
        self.v.add(path)
        with self.assertRaises(FileExistsError):
            self.v.add(path)
        with self.assertRaises(FileExistsError):
            self.v.export(path.name,path)
        obj=self.folder/self.v.items[path.name][0]
        data=obj.read_bytes()
        obj.write_bytes(data[CHUNK+16:]+data[:CHUNK+16])
        with self.assertRaises(InvalidTag):
            self.v.export(path.name,self.root/'new')

    def test_untrusted_paths_and_quotas(self):
        for n in ['../outside.txt','a/b.txt','bad\n.txt','x\u202e.txt','x'*255+'.txt']:
            with self.assertRaises(ValueError):
                self.v.save_note(n,'x')
        src=self.root/'large'
        with src.open('wb') as f:
            f.truncate(MAX_SIZE+1)
        link=self.root/'sym'
        link.symlink_to(src)
        fifo=self.root/'fifo'
        os.mkfifo(fifo)
        for p in (link,fifo,src,self.folder/INDEX):
            with self.assertRaises((ValueError,OSError)):
                self.v.add(p)
        self.v.lock()
        self.folder.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.v.unlock(self.password)

    def test_commit_failure_preserves_previous_revision(self):
        self.v.save_note('x.txt','initial')
        with patch('vault.os.replace',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                self.v.save_note('x.txt','changed',replace=True)
        self.v.lock()
        self.v.unlock(self.password)
        self.assertEqual(self.v.read_small('x.txt'),b'initial')
        self.assertEqual(len(list(self.folder.iterdir())),2)

    def test_rust_custody_isolates_keys_and_enforces_seccomp(self):
        self.v.save_note('secret.txt', 'vault-custody-payload')
        # Python must hold zero master or per-item key material.
        self.assertIs(self.v.key, True)
        self.assertIsNotNone(self.v.custody)
        for rec in self.v.items.values():
            self.assertIsNone(rec[1])
        pid = self.v.custody.pid
        status = Path(f'/proc/{pid}/status').read_text()
        self.assertIn('Seccomp:\t2\n', status)
        self.assertIn('NoNewPrivs:\t1\n', status)
        vmlck = next(int(l.split()[1]) for l in status.splitlines() if l.startswith('VmLck:'))
        self.assertGreater(vmlck, 0)
        # Lock must wipe and terminate the custody process cleanly.
        self.v.lock()
        self.assertIsNone(self.v.custody)
        self.assertFalse(Path(f'/proc/{pid}').exists())
        # Reopen works cleanly with a new custody process.
        self.v.unlock(self.password)
        self.assertEqual(self.v.read_small('secret.txt'), b'vault-custody-payload')

    def test_password_rotation_and_security_status(self):
        self.v.save_note('keep.txt', 'before-rotation')
        status = self.v.security_status()
        self.assertEqual(status['format'], 'VMFOLDER2')
        self.assertTrue(status['python_holds_zero_item_keys'])
        self.assertEqual(status['seccomp'], 2)
        self.assertEqual(status['no_new_privs'], 1)
        self.assertGreater(status['vm_lock_kib'], 0)
        new_pw = secrets.token_urlsafe(24)
        # Wrong old password must fail closed and leave vault intact.
        with self.assertRaises(InvalidTag):
            self.v.change_password('wrong-password-1234', new_pw)
        # Same password rejected.
        with self.assertRaises(ValueError):
            self.v.change_password(self.password, self.password)
        # Short new password rejected.
        with self.assertRaises(ValueError):
            self.v.change_password(self.password, 'short')
        # Valid rotation succeeds atomically.
        self.v.change_password(self.password, new_pw)
        self.assertEqual(self.v.read_small('keep.txt'), b'before-rotation')
        self.v.save_note('after.txt', 'after-rotation')
        self.v.lock()
        # Old password must no longer unlock.
        with self.assertRaises(InvalidTag):
            self.v.unlock(self.password)
        # New password unlocks and preserves both pre- and post-rotation items.
        self.v.unlock(new_pw)
        self.assertEqual(self.v.read_small('keep.txt'), b'before-rotation')
        self.assertEqual(self.v.read_small('after.txt'), b'after-rotation')

    def test_password_rotation_fails_closed_if_commit_fails_after_replace(self):
        self.v.save_note('persist.txt', 'must-survive')
        rotated_pw = secrets.token_urlsafe(24)
        with patch.object(self.v.custody, 'commit_password', side_effect=OSError('custody lost')):
            with self.assertRaises(OSError):
                self.v.change_password(self.password, rotated_pw)
        # Vault must be locked fail-closed instead of staying open with stale salt/key.
        self.assertIsNone(self.v.key)
        self.assertIsNone(self.v.custody)
        self.assertIsNone(self.v.lock_fd)
        # On-disk catalog already committed rotated_pw and opens cleanly with it.
        self.v.unlock(rotated_pw)
        self.assertEqual(self.v.read_small('persist.txt'), b'must-survive')

    def test_custody_rejects_unauthenticated_rotation_and_locks_out(self):
        self.v.save_note('guard.txt', 'sealed')
        bad_pw = 'wrong-password-for-custody'
        new_pw = 'rotated-password-for-custody'
        new_salt = b'\x22' * 16
        # Direct Q and P with wrong current password must fail with InvalidTag.
        with self.assertRaises(InvalidTag):
            self.v.custody.seal_catalog_with_password(
                bad_pw, self.v.salt, new_pw, new_salt, b'VMFOLDER2' + new_salt, self.v.items
            )
        with self.assertRaises(InvalidTag):
            self.v.custody.commit_password(bad_pw, self.v.salt, new_pw, new_salt)
        # Five total auth failures must wipe and terminate custody fail-closed.
        for _ in range(3):
            with self.assertRaises((InvalidTag, ValueError, OSError)):
                self.v.custody.verify_password(bad_pw, self.v.salt)
        with self.assertRaises((ValueError, OSError)):
            self.v.custody.new_key()


if __name__=='__main__':
    unittest.main(verbosity=2)
