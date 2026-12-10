import os
from pathlib import Path
import subprocess
import sys

project = Path(__file__).resolve().parent
pythonw = project / ".venv" / "Scripts" / "pythonw.exe"
if pythonw.is_file() and Path(sys.prefix).resolve() != (project / ".venv").resolve():
    subprocess.Popen([str(pythonw), str(Path(__file__).resolve())], cwd=project)
else:
    os.chdir(project)
    from packaudit.gui import main
    main()
