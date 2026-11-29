# D-drive setup for Windows

The coding session that created this project could read D: but could not write it or access WSL/Docker. Therefore no VM was installed and no D: checkout was created in that session. GitHub's Linux runners provide the initial execution evidence.

## Storage plan

Use D:\Projects\Buffer-Overflow-Mitigation for the repository and a separate directory such as D:\VMs\Buffer-Overflow-Lab for the Linux VM disk. Keep ISO downloads on D: too.

An initial planning allowance is about 20-25 GB for a minimal Linux VM plus toolchain and experiment files. This is an estimate, not an installer guarantee. A dynamically allocated disk grows with use. Limit snapshots and fuzzing corpora if storage is tight. Start with 4 GB guest RAM and 2 virtual CPUs; adjust to available host resources.

Use an existing compatible VM if one is already available rather than downloading another image. An existing WSL installation may be useful for development, but no existing distribution was inspected or moved during this work.

## Checkout

Open a normal PowerShell terminal with access to D:. These commands create a new checkout and do not move existing projects:

    Set-Location D:\Projects
    git clone https://github.com/Ayaan1911/Buffer-Overflow-Mitigation.git
    Set-Location .\Buffer-Overflow-Mitigation
    git switch feat/mitigation-lab-core

After the development branch is merged, use main instead. Open this D: folder as the Codex workspace so future local edits target the intended drive.

## Linux

Configure the chosen VM's disk location on D: before installing Linux. Use a regular guest user. Do not enable sensitive shared host folders for vulnerable experiments.

On an Ubuntu/Debian guest, install the packaged toolchain rather than compiling LLVM from source:

    sudo apt-get update
    sudo apt-get install --no-install-recommends git python3 gcc clang make binutils time gdb

The package installation needs administrator rights inside the guest. All lab builds and experiments run afterwards as the ordinary user:

    git clone https://github.com/Ayaan1911/Buffer-Overflow-Mitigation.git
    cd Buffer-Overflow-Mitigation
    git switch feat/mitigation-lab-core
    python3 -m bomlab doctor --cc gcc
    python3 -m unittest discover -s tests -v
    python3 -m bomlab evaluate --cc gcc
    python3 -m bomlab evaluate --cc clang

The guest checkout and its output reside in the VM disk on D:. No Docker, Python virtual environment, pip dependencies, Windows GCC installation, or cloud deployment is required.

Windows and the VM software can still create some system/cache files on C:. No attempt was made to relocate system directories, existing Docker/WSL disks, or user files.
