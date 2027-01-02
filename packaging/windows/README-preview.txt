CommSCraft Connect for Windows (preview)
========================================

This is a preview of CommSCraft Connect for 64-bit Windows (x86_64), the
same programs as on Linux: commscraft-connect.exe is the desktop client
(the window), commscraft-connect-cli.exe the terminal client. Both sign
in to Skype for Business Server and to CommSCraft Core and stay signed in
(contacts, presence, messages, calls, meetings). They are built and their
tests pass on Windows; it is a preview because they have not yet been
used on Windows as widely as on Linux. Please report problems as issues.

The desktop client on Windows, compared with Linux: sharing the screen
asks in a window of its own what to share - the whole desktop, one
monitor or one window - and shares nothing before you confirm it; Kerberos without a password uses the Windows account
you are signed in with; a password you ask it to remember is kept in
Windows' Credential Manager on this computer only; the options list
Windows' sound devices, and the one you choose is used by the client
only (Windows' default devices stay as they are). While you are signed
in, closing the window keeps the client running behind its icon in the
notification area (Windows may first put the icon under the arrow);
the icon's menu opens the window, sets your status, turns notifications
off and quits. Incoming calls, invitations and new messages show as
Windows notifications (answer or decline a call there; a click opens
the conversation); while notifications are off for the client, it shows
its own window, and a call still ringing when they are switched on again
shows as a notification. Turned on in the options, Ctrl+Shift+M (mute)
and Ctrl+Shift+Space (push-to-talk) work also outside the window.
Sharing with control takes the main monitor. It draws through Direct3D 12 (without a graphics driver,
as in a virtual machine, with Windows' own software rendering); if it
cannot start, it says why in a message box.

Calls offer Opus besides G.722 and G.711, as on Linux (through FFmpeg,
whose DLLs are in this folder), and video: the camera through DirectShow
(the first camera Windows lists, or the one COMMSCRAFT_CAMERA names), the
received video decoded by a helper process confined in an AppContainer
without capabilities. Sending H.264 needs Cisco's codec:
  commscraft-connect-cli openh264 install
  commscraft-connect-cli video-check
The second command checks, locally, that the confined helper decodes a
picture. /share shares the whole desktop - every monitor - as video;
/sharerdp shares the main monitor, and a viewer may get control of it.
Sharing one monitor or window (the desktop client's share picker) and
live captions are not yet in the terminal client on Windows.

Administrators can restrict the sign-in methods (for example Kerberos
only) in C:\Program Files\CommSCraft-Connect\auth-policy.conf. The file
and its folder must belong to the administrators and be changeable by
them alone; otherwise the sign-in stops. The format is described in
docs/security.md of the repository (rule SR-90).

Sign-in
-------
  commscraft-connect-cli interactive --aor sip:alice@contoso.com ^
      --user alice --domain CONTOSO --authorized

The password is asked for in the console (it is not shown). With
--kerberos the client signs in with Kerberos (NTLM if Kerberos fails);
with --signed-in-user it uses the Windows account you are signed in with
and asks no password (single sign-on, Kerberos only). Run the program
without arguments for all options.

Your files are kept in %APPDATA%\CommSCraft-Connect and
%LOCALAPPDATA%\CommSCraft-Connect, readable by you, the system and the
administrators only.

Checking the download
---------------------
The programs are not yet code-signed, so Windows SmartScreen may warn when
it is first started. Check the download instead:

1. SHA256SUMS.txt of the release lists the ZIP's SHA-256:
     certutil -hashfile commscraft-connect-VERSION-windows-x86_64.zip SHA256
2. SHA256SUMS.txt.asc is its OpenPGP signature by the release key
   (docs/releases.md in the repository, section "OpenPGP signature").
3. The build provenance of the ZIP is attested by GitHub:
     gh attestation verify commscraft-connect-VERSION-windows-x86_64.zip ^
         -R CommSCraft-org/CommSCraft-Connect

Licence: MIT or Apache-2.0 (LICENSE-MIT, LICENSE-APACHE). The software
bills of materials of the Rust dependencies are commscraft-connect.cdx.json
and commscraft-connect-cli.cdx.json.
Source and documentation: https://github.com/CommSCraft-org/CommSCraft-Connect

The DLLs beside the programs are FFmpeg (av*.dll and sw*.dll;
LGPL-2.1-or-later, built without GPL or non-free parts), libopus
(opus.dll; BSD-3-Clause) and noopenh264 (openh264-8.dll,
LGPL-2.1-or-later: OpenH264's interface without an encoder). Their licences are in licenses\, the source tarballs they were
built from and the configuration in sources\. You may replace these DLLs
with your own builds of the same versions.

H.264 (what Skype for Business sends) needs Cisco's OpenH264, which Cisco
licenses for its own binary only. In a folder you can write to,
  commscraft-connect-cli openh264 install
downloads it from Cisco, checks its size and SHA-256 against the values
pinned in the program, and puts it in place of openh264-8.dll (kept as
openh264-8.dll.stand-in); the next start uses it. "openh264 remove" puts
the stand-in back, "openh264 status" says which one is in use.
OpenH264 Video Codec provided by Cisco Systems, Inc.
