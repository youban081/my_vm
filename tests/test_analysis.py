"""Synthetic records only. No guest executable is invoked on the host."""
import json
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from tools import analysis as a


class ReportTests(TestCase):
    def setUp(self):
        self.meta = a.metadata()
        self.out = a.READY + '\nDISK verified: reads=4 writes=40 blocks=19 probe=1 frames=3 id=1\n' + a.DISPOSED + '\n'
        self.err = ('A4_IMAGE ' + ' '.join(self.meta[k] for k in
                    ('kernel_sha256', 'initrd_sha256', 'probe_sha256')) +
                    '\nRESOURCE measured: worker_peak_bytes=20480000; case=analysis\n'
                    'A4_VALID 1 2604 2 8 3 5 4 9 5 1 6 8 7 128 8 2 9 38 10 10\n')

    def test_guest_data_cannot_supply_lifecycle_or_relabel_input(self):
        for out in ('', a.READY, a.DISPOSED, self.out + a.DISPOSED, self.out[::-1]):
            with self.assertRaises(ValueError):
                a.decode(out, self.err, self.meta)
        for field in ('kernel_sha256', 'initrd_sha256', 'probe_sha256'):
            with self.assertRaises(ValueError):
                a.decode(self.out, self.err, dict(self.meta, **{field: '0'*64}))

    def test_disk_proof_is_mandatory_and_bounded(self):
        for before, after in [('reads=4','reads=256'),('reads=4','reads=1'),
                              ('writes=40','writes=2'),('probe=1','probe=0'),
                              ('blocks=19','blocks=65'),('frames=3','frames=2'),
                              ('frames=3','frames=2049'),('reads=4','reads=217'),
                              (' id=1',''),('id=1','id=0')]:
            with self.assertRaises(ValueError):
                a.decode(self.out.replace(before, after),self.err,self.meta)

    def test_no_report_on_missing_events_injection_or_wrong_pid(self):
        for before, after in [(' 10 10', ''), (' 6 8', ' 6 10'), (' 3 5', ' 1 5'),
                              (' 4 9', ' 4 <script>'), (' 8 2', ' 8 2\r\nfoo'),
                              ('20480000', '0'), ('A4_VALID', 'A4_VALID ' + '1'*3000),
                              ('128', '１２８'), ('128', '128\x1b[2J'), ('2604', '+2604')]:
            with self.assertRaises(ValueError):
                a.decode(self.out, self.err.replace(before, after), self.meta)

    def test_private_persistence_and_indeterminate_verdict(self):
        report = a.decode(self.out, self.err, self.meta)
        self.assertEqual(report['guest']['processes'][1]['pid'], 8)
        with TemporaryDirectory() as d, mock.patch.object(a, 'REPORTS', Path(d) / 'reports'):
            path = a.save(report)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(len(json.loads(path.read_text())['guest']['events']), 10)
            path2 = a.save(a.failure(True, True))
            self.assertNotEqual(path, path2)
            failed = json.loads(path2.read_text())
            self.assertEqual(failed['assessment']['verdict'], 'unknown')
            self.assertEqual(failed['guest']['events'], [])
            self.assertEqual(failed['guest']['missing_expected_events'], 'unknown')
            a.REPORTS.chmod(0o755)
            with self.assertRaises(PermissionError):
                a.save(report)

    def test_report_dir_cannot_redirect_writes(self):
        with TemporaryDirectory() as d, mock.patch.object(a, 'REPORTS', Path(d) / 'reports'):
            a.REPORTS.symlink_to(d, target_is_directory=True)
            with self.assertRaises(PermissionError):
                a.save(a.failure())


class DisplayTests(TestCase):
    def test_fixed_raw_rgb_length_and_values(self):
        pixels = bytes(range(256))*60
        data = a.rgb(pixels)
        self.assertEqual(len(data), 160*96*3)
        self.assertEqual(data[:3], bytes(3))
        self.assertEqual(data[-3:], bytes([255])*3)
        self.assertEqual(data[224*3:225*3], bytes([255,0,0]))
        for wrong in (b'', pixels[1:], pixels+b'x'):
            with self.assertRaises(ValueError):
                a.rgb(wrong)

    def test_pointer_mapping_rejects_letterbox_and_boundaries(self):
        self.assertEqual(a.point(160,120,320,240),(80,48))
        self.assertEqual(a.point(319,215,320,240),(159,95))
        self.assertEqual(a.point(20,0,200,96),(0,0))
        for pos in [(320,210,320,240),(0,0,320,240),(19,20,200,96),
                    (1,1,0,0),(float('nan'),1,160,96)]:
            self.assertIsNone(a.point(*pos))


class FileTests(TestCase):
    def test_snapshot_rejects_special_paths_and_malformed_payloads(self):
        import os
        with TemporaryDirectory() as d:
            path = Path(d)/'untitled'
            data = b'#!/bin/sh\nexit 4\n'
            path.write_bytes(data)
            old = a.snapshot(path)
            path.write_bytes(b'#!/bin/sh\nexit 9\n')
            self.assertEqual(old,data)
            link = Path(d)/'link'
            link.symlink_to(path)
            pipe = Path(d)/'pipe'
            os.mkfifo(pipe)
            for p in (link, pipe, Path(d)):
                with self.assertRaises((ValueError,OSError)):
                    a.snapshot(p)
            for b in (b'', b'MZ', b'#!/bin/sh\nx\0', data.ljust(65537,b'a'), b'#!/bin/bash\n'):
                with self.assertRaises(ValueError):
                    a.describe(b)
        with self.assertRaises(ValueError):
            a.Session(live=True,data=data)

    def test_file_evidence_is_bound_to_hash_length_and_guest_events(self):
        info = a.describe(b'#!/bin/sh\nexit 4\n')
        head = (f"{a.READY}\nINPUT verified: sha256={info['sha256']} bytes=17 kind=1\n"
                f"FILE disk: reads=8 writes=14 blocks=12 id=1\n{a.DISPOSED}\n")
        m = a.metadata()
        err = (f"A4_IMAGE {m['kernel_sha256']} {m['initrd_sha256']} {m['probe_sha256']}\n"
               "RESOURCE measured: worker_peak_bytes=19000000; case=analysis\n"
               "A4_VALID 1 2604 2 1 3 17 4 18 5 4 6 1900 7 200 8 300 9 1 10 2 11 0 12 1 13 1 14 2 15 1 16 3 17 1 18 18\n")
        result = a.decode(head, err, m, info)
        self.assertEqual(result['guest']['exit_code'], 4)
        self.assertEqual(result['host']['network_mode'], 'offline')
        self.assertTrue(result['host']['isolation']['external_devices_blocked'])
        self.assertEqual(result['guest']['behavior'], {
            'fs_writes': 2, 'fs_deletes': 0, 'decoy_copied': True,
            'decoy_altered': False, 'reaped_descendants': 1,
            'spawns': 2, 'execs': 1, 'file_ops': 3, 'net_ops': 1,
        })
        self.assertEqual(result['assessment']['signals'], [
            'filesystem_writes', 'decoy_content_copied', 'background_processes_reaped',
            'process_spawned', 'child_exec_observed', 'file_write_syscall',
            'network_syscall_attempted',
        ])
        self.assertEqual(result['assessment']['verdict'], 'unknown')
        with self.assertRaises(ValueError):
            a.decode(head, err, m, info, mock_net=True)
        for changed in (head.replace(info['sha256'],'0'*64),head.replace('bytes=17','bytes=18'),
                        head.replace('kind=1','kind=2'), head.replace('writes=14','writes=249')):
            with self.assertRaises(ValueError):
                a.decode(changed,err,m,info)
        for src,dst in [('3 17','3 16'),('5 4','5 256'),('9 1','9 33'),('4 18','4 1'),
                        ('10 2','10 257'),('12 1','12 4'),('13 1','13 65'),
                        ('14 2','14 257'),('15 1','15 257'),('16 3','16 1025'),
                        ('17 1','17 1025'),('18 18','18 14'),
                        ('19000000','200000000'),('2 1','2 2')]:
            with self.assertRaises(ValueError):
                a.decode(head,err.replace(src,dst),m,info)

    def test_mock_net_and_egress_evidence_are_strictly_separated(self):
        info = a.describe(b'#!/bin/sh\nexit 0\n')
        m = a.metadata()
        sim_out = (
            f"{a.READY_SIM}\n"
            "NETSIM verified: tx=8 rx=6 dns=1 http=1 icmp=0 arp=1 blocked_ext=2 blocked_v6=0 dropped=0 flood=0 peak_bytes=4194304\n"
            f"INPUT verified: sha256={info['sha256']} bytes=17 kind=1\n"
            "FILE disk: reads=8 writes=14 blocks=12 id=1\n"
            f"{a.DISPOSED_SIM}\n"
        )
        sim_err = (
            f"A4_IMAGE {m['net_kernel_sha256']} {m['initrd_sha256']} {m['probe_sha256']}\n"
            "RESOURCE measured: worker_peak_bytes=22000000; case=sim\n"
            "A4_VALID 1 2604 2 1 3 17 4 18 5 0 6 1900 7 200 8 300 9 0 10 0 11 0 12 0 13 0 14 0 15 0 16 0 17 0 18 18\n"
        )
        r = a.decode(sim_out, sim_err, m, info, mock_net=True)
        self.assertEqual(r['scenario'], 'linux-file-mock-net-v1')
        self.assertEqual(r['host']['network_mode'], 'isolated-mock-net')
        self.assertEqual(r['host']['netsim']['dns'], 1)
        self.assertEqual(r['host']['netsim']['http'], 1)
        self.assertEqual(r['host']['netsim']['blocked_ext'], 2)
        self.assertIn('external_network_blocked', r['assessment']['signals'])
        with self.assertRaises(ValueError):
            a.decode(sim_out, sim_err, m, info, mock_net=False)
        with self.assertRaises(ValueError):
            a.decode(sim_out, sim_err, m, info, egress=True)

        egr_out = (
            f"{a.READY_EGRESS}\n"
            "EGRESS verified: tx=10 rx=8 dns=1 tcp=1 blocked_private=3 blocked_policy=1 blocked_v6=1 dropped=0 killed=0 peak_bytes=2097152\n"
            f"INPUT verified: sha256={info['sha256']} bytes=17 kind=1\n"
            "FILE disk: reads=8 writes=14 blocks=12 id=1\n"
            f"{a.DISPOSED_EGRESS}\n"
        )
        egr_err = (
            f"A4_IMAGE {m['net_kernel_sha256']} {m['initrd_sha256']} {m['probe_sha256']}\n"
            "RESOURCE measured: worker_peak_bytes=22500000; case=egress\n"
            "A4_VALID 1 2604 2 1 3 17 4 18 5 0 6 1900 7 200 8 300 9 0 10 0 11 0 12 0 13 0 14 0 15 0 16 0 17 0 18 18\n"
        )
        re_ = a.decode(egr_out, egr_err, m, info, egress=True)
        self.assertEqual(re_['scenario'], 'linux-app-egress-v1')
        self.assertEqual(re_['host']['network_mode'], 'dedicated-egress')
        self.assertEqual(re_['host']['egress']['blocked_private'], 3)
        self.assertIn('egress_private_blocked', re_['assessment']['signals'])
        with self.assertRaises(ValueError):
            a.decode(egr_out.replace('killed=0', 'killed=1'), egr_err, m, info, egress=True)
        with self.assertRaises(ValueError):
            a.decode(egr_out, egr_err, m, info, mock_net=True, egress=True)
        with self.assertRaises(ValueError):
            a.Session(data=b'#!/bin/sh\nexit 0\n', profile=b'APP2' + b'\x01' * 28, mock_net=True)
        with self.assertRaises(ValueError):
            a.Session(data=b'#!/bin/sh\nexit 0\n', egress={'policy': b'EGR1' + b'\x01'*16, 'tunnel_fd': 3})
        with self.assertRaises(ValueError):
            a.Session(live=True, mock_net=True)
