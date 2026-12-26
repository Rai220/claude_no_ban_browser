from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mac_home as m


class Sharing(unittest.TestCase):
    first = {'store_id':'a'*32, 'timezone':'Asia/Dubai'}
    other = {'store_id':'b'*32, 'timezone':'America/New_York'}

    def test_mode_is_per_profile_and_network_test_has_none(self):
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'DATA', Path(d)):
            self.assertEqual(m.mode_for(self.first), 'off')
            m.save_mode(self.first, 'rw')
            self.assertEqual(m.mode_for(self.first), 'rw')
            self.assertEqual(m.mode_for(self.other), 'off')
            self.assertEqual(m.MacHome(self.first, test=True).mode, 'off')
            self.assertRaises(ValueError, m.save_mode, self.first, 'invalid')
            m.mode_file(self.first).chmod(0o644)
            self.assertRaises(RuntimeError, m.mode_for, self.first)

    def test_no_host_relabel_or_chown(self):
        item = m.MacHome(self.other, test=True)
        item.mode='rw'
        item.root=Path('/Users/demo')
        item.masks=['.ssh','Library','Applications']
        cmd=item.args()
        self.assertIn('--tz=America/New_York',cmd)
        self.assertIn('--env=TZ=America/New_York',cmd)
        self.assertIn('--userns=keep-id:uid=1000,gid=1000',cmd)
        self.assertIn('--mount=type=bind,src=/Users/demo,dst=/Users/demo,rw,bind-nonrecursive',cmd)
        self.assertIn('--security-opt=mask=/Users/demo/.ssh:/Users/demo/Library:/Users/demo/Applications',cmd)
        self.assertFalse(any(s.endswith((':U', ':Z', ':z')) for s in cmd))
        volume = {'Type':'volume','Name':'profile','Destination':'/home/claude'}
        host = {'Type':'bind','Source':'/Users/demo','Destination':'/Users/demo','RW':True,'Propagation':'private'}
        self.assertTrue(item.check({'Mounts':[host,volume]},'profile'))
        for changed in ({'RW':False},{'Source':'/'},{'Destination':'/opt'},{'Propagation':'shared'}):
            self.assertFalse(item.check({'Mounts':[volume,{**host,**changed}]},'profile'))
        self.assertFalse(item.check({'Mounts':[volume]},'profile'))
        self.assertFalse(item.check({'Mounts':[volume,host,host]},'profile'))

    def test_timezone(self):
        self.assertEqual(m.zone(self.first), 'Asia/Dubai')
        for bad in ['../x','-7','//etc/passwd','ABC:xyz','',None]:
            self.assertRaises(ValueError, m.zone, {'timezone':bad})
