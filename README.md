fidod virtual FIDO2 authenticator

fidod is a virtual authenticator for use with passkey logins.
It is using FIDO2 specifications, so older web sites using U2F may not work.

fidod is roughly emulating the hardware USB key logins, except that the actual vault
is (by default) in user's home directory rather then on the USB key.
The idea is that since the ssh credentials are allowed to be kept in user's home, similarly
the passkey ceredentials could be stored there, and it will be up to a user to backup or
copy it on other systems.

The vault with passkey data requires a password to unlock it on emulator's startup.
That password can be entered from the keyboard, or for automatic startup from
a cmdline stdin, from a file specified on a command line, or (for testing - least secure)
as an argument on cmdline.

Here are couple examples of the command line:

#supply vault pass on stdin, use zenity to get user approval, the approval valid 300s

echo mypass | ./fidod -u zenity -t 300 -P -

#the vault pass is read from a file, the user interaction via terminal

./fidod -P ~/.config/fidod/pass 

#vault password on cmdline, least secure, really for testing only

./fidod -p mypass

#add -v or -vv to get more debug data, no options specified, user will be prompted vie zenity dialog boxes

./fidod -u zenity -v


To build:

make

Needs libsodium-dev, libcrypto-dev (libssl-dev)

To run:
Needs libsodium, libcrypto, zenity

The sample udev file is needed to allow run as a user (or hidraw permissions will need to be modified).
If run with sudo, the vault will be created in /root directory.

The sample fidod.service file is to start fidod on boot, so it is ready to answer authentication requests.

The vault pass file for security needs to be 0600 - accesible by owner only.

Optionally to avoid portability problems, you can staticly link libsodium.a, e.g.

cc -O2 -Wall -Wextra -D_GNU_SOURCE -o fidod fidod.c ctap2.c prompt.c store.c \
  -lcrypto  /usr/lib/x86_64-linux-gnu/libsodium.a

Zenity is not strictly required, It is needed if fidod is to be run unattended on startup, 
because it allows to communicate with the user.

