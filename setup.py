import os
import shutil
import subprocess
import sys

# pinned versions
COMMON = ["flask==3.1.3", "pycryptodome==4.6.0"]
REQUIREMENTS = {
    "win32": COMMON + ["pywebview==6.2.1", "nuitka"],  # only for build
    "other": COMMON + ["pywebview[qt]==6.2.1"],
}


def create_virtualenv(venv_name="env"):
    venv_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), venv_name)

    if not os.path.isdir(venv_dir):
        print(f"creating virtual environment {venv_name}...")
        subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
        print(f"virtual environment {venv_name} created successfully.")
    else:
        print(f"virtual environment {venv_name} already exists.")

    return venv_dir


def install_requirements(venv_dir):
    requirements = REQUIREMENTS["win32" if sys.platform == "win32" else "other"]
    pip = os.path.join(venv_dir, "Scripts" if sys.platform == "win32" else "bin", "pip")
    print("installing required packages...")
    subprocess.check_call([pip, "install"] + requirements)
    print("requirements installed successfully.")


def build_project():
    if sys.platform != "win32":
        print("build command only available for windows; run as native python application: python main.py")
        sys.exit()

    build_command = [
        sys.executable, "-m", "nuitka", "--standalone", "--onefile", "--windows-console-mode=disable",
        "--windows-icon-from-ico=gui/assets/icon.ico",
        "--include-data-dir=gui=gui", "--include-data-dir=lib=lib", "main.py",
    ]
    print(f"running build command: {' '.join(build_command)}")
    subprocess.check_call(build_command)
    print("build process completed successfully.")
    for d in ("main.build", "main.dist", "main.onefile-build"):
        if os.path.isdir(d):
            shutil.rmtree(d)


def main():
    if len(sys.argv) > 1 and sys.argv[1].lower() == "build":
        build_project()
        return

    venv_dir = create_virtualenv()
    install_requirements(venv_dir)
    if sys.platform == "win32":
        print(f"virtual environment created and dependencies installed.\nto activate the environment, run:\n{venv_dir}\\Scripts\\activate.bat")
    else:
        print(f"virtual environment created and dependencies installed.\nto activate the environment, run:\nsource {venv_dir}/bin/activate")


if __name__ == "__main__":
    main()
