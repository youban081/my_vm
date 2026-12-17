"""Offline notice and provenance tests. --sources also checks local release inputs."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile

import notices
import wine_sources
from prepare_gui_packages import package_stanzas

ROOT=wine_sources.ROOT
EVIDENCE=wine_sources.EVIDENCE


def pins():
    expected=set()
    for group in ('gui','wine','guest-tls'):
        for row in json.loads((ROOT/f'config/{group}-ubuntu.json').read_text()):
            expected.add(('Ubuntu',row['Package'],row['Version'],row['SHA256']))
    base=json.loads((ROOT/'config/analysis-ubuntu.json').read_text())
    base.extend(p for p in tomllib.loads((ROOT/'config/guest-sources.toml').read_text())['packages']
                if p['name']=='busybox-static')
    for row in base:
        expected.add(('Ubuntu',row['name'],row['version'],row['sha256']))
    for row in tomllib.loads((ROOT/'Cargo.lock').read_text())['package']:
        if 'source' in row:
            expected.add(('Cargo',row['name'],row['version'],row['checksum']))
    return expected


def verify_catalog(groups):
    listed={(p['origin'],p['name'],p['version'],p['sha256']) for p in groups
            if p['origin'] in ('Ubuntu','Cargo')}
    if listed!=pins():raise ValueError('notices out of sync with dependencies')
    kernel=tomllib.loads((ROOT/'config/minimal-kernel.toml').read_text())
    if not any(p['name']=='Linux' and p['version']==kernel['version'] and p['sha256']==kernel['sha256']
               for p in groups):raise ValueError('kernel mismatch')
    wine=next(p for p in json.loads(wine_sources.LOCK.read_text())['packages'] if p['source']=='wine')
    orig=next(r for r in wine['files'] if '.orig.tar.' in r['path'])
    if not any(p['name']=='Wine' and p['version']==wine['version'] and p['sha256']==orig['sha256']
               for p in groups):raise ValueError('Wine mismatch')
    upstream_tls=ROOT/'config/guest-tls-upstream.json'
    if upstream_tls.exists():
        u=json.loads(upstream_tls.read_text())
        if not any(p['name']=='Mbed TLS' and p['version']==u['version'] and p['sha256']==u['sha256']
                   for p in groups):raise ValueError('Mbed TLS mismatch')


class NoticeTests(unittest.TestCase):
    def test_texts_and_pins(self):
        catalog=notices.Notices()
        verify_catalog(catalog.groups)
        hashes=set()
        for i,p in enumerate(catalog.groups):
            self.assertTrue(p['documents'])
            for j,d in enumerate(p['documents']):
                self.assertTrue(catalog.document(i,j).strip())
                hashes.add(d['sha256'])
        self.assertEqual(set(catalog.archive.namelist()),{'texts/'+h+'.txt' for h in hashes}|{'index.json','README.md'})
        self.assertEqual(catalog.archive.read('README.md'),(ROOT/'licenses/README.md').read_bytes())
        self.assertEqual(catalog.archive.testzip(),None)
        self.assertEqual(len(hashes),json.loads((EVIDENCE/'audit.json').read_text())['unique_texts'])

    def test_missing_or_changed_dependencies(self):
        groups=notices.Notices().groups
        with self.assertRaises(ValueError):verify_catalog([p for p in groups if p['name']!='wine64'])
        for name in ('Linux','Wine','libwine','kvm-ioctls'):
            with self.assertRaises(ValueError):
                verify_catalog([dict(p,version='changed') if p['name']==name else p for p in groups])

    def test_reject_untrusted_archive_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp, patch('zipfile.ZipFile',side_effect=AssertionError('parsed')):
            path=Path(tmp)/'third.zip'
            raw=notices.ARCHIVE.read_bytes()
            for data in (b'',raw[:-1],raw[:-1]+bytes([raw[-1]^1]),raw+b'x'):
                path.write_bytes(data)
                with self.assertRaises(ValueError):notices.Notices(path)

    def test_digest_and_size(self):
        catalog=notices.Notices()
        ref=catalog.groups[0]['documents'][0]
        ref['bytes']+=1
        with self.assertRaises(ValueError):catalog.document(0,0)
        ref['bytes']-=1
        with patch.object(catalog,'read',return_value=b'X'*ref['bytes']):
            with self.assertRaises(ValueError):catalog.document(0,0)

    def test_scoped_package_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'Packages'
            path.write_bytes(b'Package: a\nVersion: 1\n\nPackage: b\nVersion: 2\n\n')
            self.assertEqual(len(list(package_stanzas(path,None))),2)
            self.assertEqual(list(package_stanzas(path,{'b'})),['Package: b\nVersion: 2\n\n'])
            self.assertEqual(list(package_stanzas(path,{'c'})),[])

    def test_reject_unpinned_origin_size_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(wine_sources,'CACHE',Path(tmp)), \
                patch('urllib.request.build_opener',side_effect=AssertionError('network')):
            for url in ('https://example.com/file','pool/universe/w/wine/../file','pool/main/w/wine/file'):
                with self.assertRaises(ValueError):wine_sources.obtain(url,1,'0'*64,True)
            path=Path(tmp)/'file'
            path.write_bytes(b'x')
            for size in (1,2):
                with self.assertRaises(ValueError):wine_sources.obtain('pool/universe/w/wine/file',size,'0'*64,False)

    def test_source_manifest(self):
        lock=json.loads(wine_sources.LOCK.read_text())
        evidence=json.loads((EVIDENCE/'sources.json').read_text())
        self.assertEqual(evidence['lock_sha256'],wine_sources.digest(wine_sources.LOCK))
        self.assertEqual(evidence['archive'],lock['index'])
        self.assertEqual({s['package']:s['fingerprint'] for s in evidence['signatures']},wine_sources.SIGNERS)
        self.assertEqual({n:p['version'] for p in lock['packages'] for n in p['binaries']},
                         {r['Package']:r['Version'] for r in json.loads(wine_sources.PINS.read_text())})


def check_sources():
    audit=json.loads((EVIDENCE/'audit.json').read_text())
    source=wine_sources.CACHE/'my-vm-wine-sources.zip'
    wine_sources.verify(source,audit['source_archive_bytes'],audit['source_archive_sha256'])
    records={Path(r['path']).name:r for p in json.loads(wine_sources.LOCK.read_text())['packages'] for r in p['files']}
    with zipfile.ZipFile(source) as z:
        if len(z.namelist())!=len(set(z.namelist())) or z.testzip():raise ValueError('source archive structure')
        for name,r in records.items():
            with z.open(name) as f:
                if z.getinfo(name).file_size!=r['size'] or hashlib.file_digest(f,'sha256').hexdigest()!=r['sha256']:
                    raise ValueError('source mismatch')
        for n in set(z.namelist())-records.keys():
            if not n.startswith(('licenses/','tools/','config/','guest/analysis/','docs/evidence/licenses/')) or '..' in n:
                raise ValueError('unexpected file')
            if z.read(n)!=(ROOT/n).read_bytes():raise ValueError('stale build input '+n)
    for row in audit['runtime_artifacts']:
        wine_sources.verify(ROOT/row['relpath'],row['bytes'],row['sha256'])
    print('Source archive and runtime digests verified')


if __name__=='__main__':
    if sys.argv[1:]==['--sources']:
        check_sources()
        sys.argv.pop()
    unittest.main(verbosity=2)
