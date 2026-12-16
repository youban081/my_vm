"""Storage boundary tests with no guest execution."""
from pathlib import Path
import tempfile, unittest
from unittest.mock import patch
from apps import HEADER,LNX2,ENTRY,validate,install,load,load_profile,normalize_gui
from vault import Vault


def entry(name,data=b''):
    return ENTRY.pack(len(name),len(data))+name+data

class GuiStorage(unittest.TestCase):
    def test_nested_binary_and_legacy_boundaries(self):
        state=entry(b'.config/')+entry(b'.config/blob',bytes(60000))+entry(b'empty/')+entry('한글 파일.txt'.encode(),b'text')
        self.assertEqual(validate(state,True),4)
        with self.assertRaises(ValueError):validate(state)
        self.assertEqual(validate(entry(b'x',bytes(131066)),True),1)
        for bad in [entry(b'x',bytes(131067)),entry(b'/a'),entry(b'a//b'),entry(b'../x'),entry(b'a/../b'),entry(b'a/./b'),entry(b'a/b'),entry(b'a/',b'x'),entry(b'a/')+entry(b'a'),entry(b'a')+entry(b'a/'),entry(b'a/')*2,entry(b'a\0b'),entry(b'a\\b'),entry(b'a/'*9)+entry(b'x'),b''.join(entry(f'x{i}'.encode()) for i in range(129))]:
            with self.assertRaises(ValueError,msg=str(bad[:40])):validate(bad,True)
        with tempfile.TemporaryDirectory() as tmp:
            v=Vault(Path(tmp)/'folder');v.unlock('Synthetic GUI password',create=True)
            code=b'#!/bin/sh\nexit 0\n'
            with patch('subprocess.Popen',side_effect=AssertionError('host launch')):
                install(v,'gui',code,gui=True)
                _,_,identity=load_profile(v,'gui')
                v.put_app('gui',LNX2.pack(b'LNX3',len(code),identity)+code+state,v.items['app/gui'][0])
                install(v,'cli',code)
                elf=bytearray(1048576);elf[:7]=b'\x7fELF\x02\x01\x01';elf[16]=2;elf[18]=62
                install(v,'large',bytes(elf),gui=True)
                self.assertEqual(len(load(v,'large')[0]),1048576)
            v.lock();v.unlock('Synthetic GUI password')
            self.assertEqual(load(v,'gui'),(code,normalize_gui(state)))
            self.assertEqual(normalize_gui(entry(b'b')+entry(b'a')),normalize_gui(entry(b'a')+entry(b'b')))
            self.assertEqual(load(v,'cli'),(code,b''))
            self.assertEqual(load_profile(v,'gui')[2],identity)
            v.lock()

if __name__=='__main__':unittest.main(verbosity=2)
