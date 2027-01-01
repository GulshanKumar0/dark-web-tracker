import io
import json
from pathlib import Path
import sys
import subprocess
import textwrap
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
            with patch.object(app,"FROZEN",True),patch.object(sys,"argv",["IndiaCyberWatch.exe",flag]),patch.object(app,"run_startup_gui",return_value=False),patch.object(app,"initialize_workspace") as initialize,patch.object(app,"connect") as connect,patch.object(app,"tg_client") as telegram:
                self.assertEqual(app.main(),1)
                initialize.assert_not_called()
                connect.assert_not_called()
                telegram.assert_not_called()

    def test_parent_launches_isolated_gui_and_never_owns_tk(self):
        with patch.object(app.subprocess,"run",return_value=types.SimpleNamespace(returncode=0)) as run:
            self.assertTrue(app.run_startup_gui())
            self.assertEqual(run.call_args.args[0],[sys.executable,"--startup-gui-child"])
            self.assertEqual(run.call_args.kwargs["env"]["PYINSTALLER_RESET_ENVIRONMENT"],"1")
            self.assertTrue(app.run_startup_gui(True))
            self.assertEqual(run.call_args.args[0][-1],"--startup-password-only")
            run.return_value.returncode=1
            self.assertFalse(app.run_startup_gui())
        with patch.object(app,"FROZEN",True),patch.object(sys,"argv",["runme.exe","--password-stdin"]),patch.object(lock,"unlock",return_value=False) as unlock,patch.object(app,"run_startup_gui") as gui,patch.object(app,"initialize_workspace") as init:
            self.assertEqual(app.main(),1)
            unlock.assert_called_once_with(app.ASSETS / lock.FILENAME,password_stdin=True)
            gui.assert_not_called()
            init.assert_not_called()

    def test_gui_child_exits_without_initializing_backend(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)/"local"
            with patch.multiple(app,FROZEN=True,BASE=base),patch.object(sys,"argv",["runme.exe","--startup-gui-child"]),patch.object(app,"initialize_workspace") as init,patch.object(app,"connect") as connect,patch.object(lock,"unlock",return_value=False) as unlock,patch.object(app.operator_identity,"welcome",return_value="Synthetic Operator") as welcome:
                self.assertEqual(app.main(),1)
                self.assertFalse(base.exists())
                welcome.assert_not_called()
                unlock.return_value=True
                self.assertEqual(app.main(),0)
                welcome.assert_called_once_with(base)
                self.assertTrue(base.exists())
                init.assert_not_called()
                connect.assert_not_called()
                welcome.reset_mock()
                with patch.object(sys,"argv",["runme.exe","--startup-gui-child","--startup-password-only"]):
                    self.assertEqual(app.main(),0)
                    welcome.assert_not_called()

    @unittest.skipUnless(sys.platform=="win32","Windows Tk graphical lifecycle test")
    def test_real_tk_lifecycle_in_a_separate_process(self):
        script=textwrap.dedent("""
            import gc, tempfile, tkinter as tk
            from tkinter import simpledialog
            from pathlib import Path
            from unittest.mock import patch
            import startup_lock, operator_identity
            try:
                probe=tk.Tk()
                probe.destroy()
            except tk.TclError:
                raise SystemExit(77)
            password="synthetic-gui-test"
            with patch.object(simpledialog,"askstring",return_value=password):
                assert startup_lock.gui_unlock(startup_lock.make_verifier(password))
            gc.collect()
            original=tk.Tk
            def auto_root():
                root=original()
                def fill():
                    for widget in root.winfo_children():
                        if isinstance(widget,tk.Entry):
                            widget.delete(0,"end")
                            widget.insert(0,"Synthetic Operator")
                        if isinstance(widget,tk.Button):
                            widget.invoke()
                root.after(100,fill)
                return root
            with tempfile.TemporaryDirectory() as tmp:
                with patch.object(tk,"Tk",side_effect=auto_root):
                    assert operator_identity.welcome(Path(tmp))=="Synthetic Operator"
                assert operator_identity.read_name(Path(tmp))=="Synthetic Operator"
            gc.collect()
        """)
        result=subprocess.run([sys.executable,"-c",script],capture_output=True,text=True,timeout=30)
        if result.returncode==77:
            self.skipTest("Windows runner has no graphical desktop")
        self.assertEqual(result.returncode,0,result.stderr)

if __name__=="__main__":
    unittest.main()
