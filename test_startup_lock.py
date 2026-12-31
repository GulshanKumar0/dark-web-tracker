import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
import app
import startup_lock as lock

class StartupLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password="synthetic-test-password!"
        cls.record=lock.make_verifier(cls.password)

    def test_correct_wrong_salt_and_no_plaintext(self):
        self.assertTrue(lock.verify_password(self.password,self.record))
        self.assertFalse(lock.verify_password("wrong",self.record))
        self.assertFalse(lock.verify_password("",self.record))
        self.assertNotIn(self.password,json.dumps(self.record))
        self.assertNotEqual(self.record,lock.make_verifier(self.password))

    def test_cli_requires_real_password_and_valid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/lock.FILENAME
            path.write_text(json.dumps(self.record))
            for password,expected in [(self.password,True),("wrong",False),("",False)]:
                with patch.object(sys,"stdin",io.StringIO(password+"\n")):
                    self.assertEqual(lock.unlock(path,password_stdin=True),expected)
            with patch.object(sys,"stdin",io.StringIO(self.password+"\n")):
                self.assertFalse(lock.unlock(Path(tmp)/"absent.json",password_stdin=True))
                path.write_text('{"format":"icw-scrypt-v1","salt":null}')
                self.assertFalse(lock.unlock(path,password_stdin=True))

    def test_dialog_masks_retries_and_cancels(self):
        root=Mock()
        ask=Mock(side_effect=["wrong",self.password])
        error=Mock()
        fake=types.ModuleType("tkinter")
        fake.Tk=Mock(return_value=root)
        fake.simpledialog=types.SimpleNamespace(askstring=ask)
        fake.messagebox=types.SimpleNamespace(showerror=error)
        with patch.dict(sys.modules,{"tkinter":fake}):
            self.assertTrue(lock.gui_unlock(self.record))
            self.assertEqual(ask.call_count,2)
            self.assertTrue(ask.call_args.kwargs["show"])
            error.assert_called_once()
            root.destroy.assert_called_once()
            ask.side_effect=[None]
            self.assertFalse(lock.gui_unlock(self.record))

    def test_rejected_startup_never_touches_credentials_or_network(self):
        for flag in ("--offline","--telegram-login","--once","--automatic"):
            with patch.object(app,"FROZEN",True),patch.object(sys,"argv",["IndiaCyberWatch.exe",flag]),patch.object(lock,"unlock",return_value=False),patch.object(app,"initialize_workspace") as initialize,patch.object(app,"connect") as connect,patch.object(app,"tg_client") as telegram:
                self.assertEqual(app.main(),1)
                initialize.assert_not_called()
                connect.assert_not_called()
                telegram.assert_not_called()

if __name__=="__main__":
    unittest.main()
