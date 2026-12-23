QTMC Wallet
===========

A desktop wallet for Quantum Cash (QTMC). Website: www.qtmc.fyi

Quantum Cash is experimental software. It comes without any warranty.


Start on Windows (10 or 11, 64-bit)
-----------------------------------
Unpack the zip file and open QTMC-Wallet.exe.
The program is not signed with a paid certificate, so Windows may say
"Windows protected your PC". Check the SHA-256 checksum first (see below).
Then choose "More info" and "Run anyway".

Start on Linux (64-bit, glibc 2.31 or newer, with a desktop)
------------------------------------------------------------
    tar xzf QTMC-Wallet-*-linux.tar.gz
    cd QTMC-Wallet-*-linux
    ./qtmc-wallet-app

    If no window opens, install the usual desktop libraries and try again.
    On Ubuntu and Debian:
    sudo apt install libxkbcommon-x11-0 libgl1 libegl1


The first start
---------------
The wallet downloads the whole chain once, so it does not have to trust
anybody's server. Your balance is complete when it says "Up to date".


Keep your coins safe
--------------------
- The wallet file and its passphrase are the only way to use your coins.
  Nobody can restore them for you. Make a backup copy in Settings.
- Nobody needs your wallet file or passphrase to help you. Never share them.
- Compare the whole address before you send. A payment cannot be undone.


What it does on your computer
-----------------------------
- It connects only to the nodes listed in Settings and accepts no
  connections. Those nodes can see your internet address.
- It does not mine, collects no statistics and does not update itself.
- Files are kept in
      Windows:  %LOCALAPPDATA%\QTMC Wallet
      Linux:    ~/.local/share/qtmc-wallet
  Wallet files created by the app are in the "wallets" folder there.
  Do not delete that folder before you have a backup.


Check the download
------------------
Compare the result with SHA256SUMS.txt from the download page:
    Windows (PowerShell):  Get-FileHash QTMC-Wallet-0.1.1-windows.zip
    Linux:                 sha256sum QTMC-Wallet-0.1.1-linux.tar.gz

The licences are in LICENSE.txt and THIRD-PARTY-LICENSES.txt.
