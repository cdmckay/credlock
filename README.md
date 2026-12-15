# credlock

credlock hands secrets to one command at a time, after you've seen exactly what
is being asked for, by whom, and why.

```bash
GITHUB_TOKEN='op://Personal/GitHub/token' \
  credlock run --account my --reason "list my open pull requests" -- gh pr list
```

The first time, an approval window shows the reason, the command, the
directory, the requesting process, and each secret it wants. If you allow it,
credlock fetches everything it is missing from 1Password in one call and runs
the command with the real values in its environment. An approval lasts an hour after its
last use, and a day at most, so the next hour of runs needs no prompt at all.
A run that needs less can say so with `--ttl 15m`, and `credlock forget`
ends an approval as soon as the work is done.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-window-dark.png">
  <img src="docs/images/approval-window-light.png" width="620" alt="credlock's approval window. The reason sits in its own card, above the command, directory, requesting process, 1Password account and how long the approval lasts. The requested secrets are listed by variable and reference, above large Deny and Allow buttons and a countdown to the automatic denial.">
</picture>

It was written for coding agents, which run each command in a fresh shell with
no terminal. There, a bare `op read` asks for Touch ID on every call, because the
1Password CLI ties its approval to a terminal. credlock's helper is one
long-lived process, and the 1Password SDK ties its approval to a process.

Secret values never touch stdout, a command line, or an agent's transcript,
and reach disk only encrypted, in the [mirror](#keeping-a-copy-for-paired-machines-the-mirror),
if you keep one. Only the command you approve receives them.

## Setup

1. In the 1Password app, open **Settings → Developer** and, under
   **Integrate with the 1Password SDKs**, choose **Integrate with other apps**.
   This is separate from **Integrate with 1Password CLI**.
2. Install it, one of these ways:
   - Homebrew: `brew install cdmckay/tap/credlock`
   - Nix, on Apple Silicon Macs and Linux:
     `nix profile install github:cdmckay/credlock`
   - Go, with Apple's command line tools for cgo:
     `go install github.com/cdmckay/credlock/cmd/credlock@latest`. On Linux,
     add `-tags gtk` for the approval window, with GTK 4 and libadwaita's
     development files installed.

   On a Mac, the Nix and Homebrew builds are signed with the hardened
   runtime, and a `go install` build isn't ([Limits](#limits)). A Homebrew
   install from before the formula signed it isn't either:
   `codesign -dv "$(command -v credlock)"` shows `runtime` among its flags
   once it is, and `brew reinstall credlock` signs it.
3. Tell credlock which account the secrets are in, with `--account` or
   `CREDLOCK_ACCOUNT`. It takes the account ID (the `account_uuid` column of
   `op account list`), the sign-in address or its first part (`my`), your
   email, or the account's name as shown in the app. Run `credlock run` with no
   account to list the accounts set up on the machine.

References use the SDK's syntax, `op://vault/item/field`. The built-in
vault's name differs from the `op` CLI's, and crosses over: in a personal
account the SDK calls it `Personal` (`op` also takes `Private`), while in
1Password Business the SDK calls it `Private` (the app and `op` show
`Employee`). A `vaultNotFound` error lists the account's vaults, and a
`fieldNotFound` error lists the item's fields, by name and type, never value.

When an agent doesn't know a reference, `credlock search` finds it by the
item's title, after you've seen what it is looking for and why:

```bash
credlock search --account my --reason "listing my open pull requests needs a GitHub token" github
```

The window shows the term and the reason, which a search must give. If you
allow it, the agent gets back up to 20 matching items, best match first, each
with its reference and its fields' names and types, never a value. Every
search asks again, and the access log shows what each one returned. It works
only where 1Password is, not from a machine that asks a hub.

### Connection troubleshooting

For a connection failure, including `desktop app connection channel is closed`,
first check **1Password > Settings > Developer > Integrate with the 1Password SDKs > Integrate with other apps**.
The **Integrate with 1Password CLI** setting is separate and does not enable SDK access.
Then check that 1Password is running and unlocked. If it still fails, run
`credlock stop`, then retry the command to clear a stale helper. Stopping
forgets every approval. If a request was denied, ask the person instead of retrying it.

### Linux

With 1Password for Linux, credlock runs its own helper and approval window
there, as on a Mac. Where 1Password isn't installed, as on a server, it asks
a hub instead ([below](#other-machines-on-your-tailnet)).

- The window is GTK 4 and libadwaita, and shows only in a Wayland session:
  under X11 any program could click its Allow ([Limits](#limits)). The Nix
  package includes it. For a machine that only asks a hub,
  `nix profile install github:cdmckay/credlock#headless` leaves GTK out.
- The 1Password SDK looks for the app only where 1Password installs it:
  `/opt/1Password` (where its `.deb` and `.rpm` put it), `/usr/bin/1password`
  or `/snap/bin/1password`, and credlock looks there to tell whether to run
  its helper. On NixOS the app is in the Nix store instead, so link it:

  ```nix
  systemd.tmpfiles.rules = [
    "L+ /opt/1Password - - - - ${config.programs._1password-gui.package}/share/1password"
  ];
  ```

  A sandbox set up before the link existed, such as an app's FHS sandbox,
  doesn't see it until that app restarts, and asks a hub meanwhile.
- Where systemd runs a user manager, the helper runs as its service
  `credlock-helper`, outside whatever started it, such as an agent's sandbox,
  and with the session's display and `PATH` rather than the caller's.
- The menu bar icon is a tray icon on Linux: the same key, count, dot and
  menu. Panels that host tray icons (StatusNotifierItem) show it, as KDE's
  and most others do; GNOME's needs its AppIndicator extension, which
  Ubuntu turns on. Without one, `credlock status` shows what the helper
  holds. There is no hub mode on Linux yet.

## Other machines on your tailnet

A machine without 1Password, such as a Linux server, can still use
`credlock run`: it asks a Mac on the same Tailscale network, which shows its
approval window, fetches from 1Password, and sends the values back over the
tailnet. The other machine keeps nothing; every run asks again, and a Mac
that holds an approval for it answers without a window.

**This needs [Tailscale](https://tailscale.com)** on the Mac and on every
machine that asks it, all in one tailnet, with MagicDNS on. credlock relies
on Tailscale to say which machine is asking, and asks Macs by their
Tailscale names. Without Tailscale there is no hub mode; credlock on a
single Mac needs none of this.

1. **On the Mac:** `credlock hub on`. It remembers the tailnet the Mac is on,
   listens only there, and adds a login item, so it keeps answering after a
   restart. `credlock hub status` lists the machines paired with it, and
   `credlock hub off` stops it, and the helper with it, forgetting every
   approval.
2. **On the other machine:** `credlock pair potato`, naming the Mac. The Mac
   shows a pairing window with a four-digit code, the terminal shows the
   same code, and its Pair button pairs them. From then on `credlock run`
   just works there. (Or set `[client] hubs = ["potato"]` in `~/.config/credlock/config.toml`,
   and the first request pairs in its own window.) `--account` there takes
   the same names as on the Mac, which resolves them with its own account
   list. The Mac remembers that list in its state folder, for when
   1Password is locked and `op` can't give it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/pairing-window-dark.png">
  <img src="docs/images/pairing-window-light.png" width="540" alt="The pairing window: 'Pair a user on papaya with this Mac?', with the four-digit code large in a purple card, who is asking, the command and directory, and Don't pair and Pair buttons.">
</picture>

How it's kept safe:

- **Tailscale says which machine is asking**, and the hub only listens on
  the tailnet it was turned on in. A caller's full Tailscale name must be in
  that tailnet, so a device elsewhere can't pass for one of yours.
- **A key says which user is asking, once paired.** credlock makes one for
  each user on the other machine, readable only by them, in
  `~/.local/state/credlock`. The user name is only what that machine
  reports, and the window says so. What ties a first pairing to you is its
  code: pair only if the window shows the code your terminal printed. After
  that, another user there can't ask in your name without your key.
- **Both ends prove themselves, over TLS 1.3.** The Mac has a key of its
  own too, and each side's is in the certificate it connects with, so the
  connection is encrypted and tied to both. The other machine remembers the
  Mac's key when it pairs and refuses a Mac that answers with another,
  before it sends anything. Something else holding the Mac's port, such as
  another user's program there, can't read what a paired machine asks or
  answer in the Mac's place, and the Mac's menu bar raises an alert when
  something holds the port. The pairing code comes from the TLS session and
  from a number each end adds, the Mac committing to its own before it sees
  the other's. Anything in the middle of a pairing can't steer the two codes
  to match: it matches by chance, 1 in 10,000, and each try is a pairing
  window on the Mac, which names the device asking.
- **A key that doesn't match is refused, and the Mac's menu bar key turns
  red** with an alert. Either credlock was reinstalled on that machine, which
  makes a new key, or something else is asking in its name. After a
  reinstall, re-pair on purpose: `credlock hub forget papaya` on the Mac,
  then `credlock pair` again. The same goes the other way: a machine refuses
  a Mac whose key changed until `credlock pair --forget potato` there.
- **Five pairing windows from one machine that end without Pair** (denied,
  unanswered, or given up on by the asker) refuse its pairing requests for
  an hour, so a window can't be put up again and again until it's allowed
  out of habit.
- **Approvals are kept per user and machine.** What you allow for papaya is
  papaya's alone, and nothing the Mac approved for itself is served to it.
  The window says first, in a card of its own, which machine is asking.
- **The hub serves only pairing and resolving** over the tailnet, and
  refuses its own Mac there: local requests use the local socket, where the
  kernel says which user is asking.
- **What it can't stop:** root on the other machine, or other programs
  running as you there, can use your key. New secrets still need your
  click, and every use shows in the menu bar. More under [Limits](#limits).

### Keeping a copy for paired machines: the mirror

1Password asks on the Mac before it gives credlock anything: once for each
new process, again after ten idle minutes, and after any lock. So a request
from another machine can only be finished by someone at the Mac. The mirror
is a copy, kept on the Mac, of secrets you choose, which the hub then serves
to any paired machine without asking 1Password. Your Allow is still needed
for every request, as before.

```sh
credlock hub mirror --account my op://Private/GitHub/token
```

The Mac asks in its window first, then reads the secret from 1Password and
keeps the copy. `credlock hub status` lists the copies (never their values),
`credlock hub unmirror REF...` drops some, `credlock hub unmirror` on its
own deletes the mirror and its key, and so does `credlock hub off`.

- **The copy is encrypted,** with AES-256-GCM, in one file,
  `~/.local/state/credlock/mirror`. Its key is in the login keychain, in an
  item only the build of credlock that stored it can read without a dialog,
  and credlock never reads it with one. credlock looks for it there alone,
  by the login keychain's path, never through the keychain list macOS
  searches, which any program running as you can change. The helper reads
  the file for each request and keeps nothing of it in memory, past the
  approval the request gets anyway. The file also lists what it holds, in
  the clear: accounts and references, never values.
- **It's for every paired machine, not this Mac.** Any machine paired with
  the Mac, including one paired after the copy was made, gets it from the
  mirror, each request after your Allow. This Mac's own requests ask
  1Password as before. To keep a machine from it, `credlock hub forget` that
  machine.
- **It stays fresh, or expires.** A copy is refreshed whenever credlock reads
  the same secret from 1Password anyway, for any machine, and one not
  refreshed in 30 days is dropped.
- **Putting back an older copy doesn't work.** The key's item holds the
  number of the last file written, and the helper refuses an older file, so
  a copy you removed can't be restored behind your back. Each change records
  its number before it writes the file, so one cut short, by a crash or a
  keychain that locks, never leaves an older file that opens: at worst the
  copies are lost, and `credlock hub mirror` copies them again.
- **After an upgrade, you copy them again.** The new build can't read the
  old build's key, and credlock never asks macOS for it ([why](#limits)).
  Requests then go to 1Password, and the menu bar says why. Run
  `credlock hub mirror` on its own at the Mac: it shows the mirror's window
  once for each account, reads the secrets from 1Password again, and keeps
  them under a new key. `credlock hub status` lists what's waiting.

## Commands

| Command | What it does |
|---|---|
| `credlock run [--reason TEXT] [--account NAME] [--ttl DURATION] [--] COMMAND…` | Runs the command with every `op://` environment variable replaced by its secret. Exits 77 if you deny the request. `--ttl` ends the approval that long from now, up to an hour, such as `15m`; it only ever shortens one. |
| `credlock search --reason TEXT [--account NAME] TERM` | Find items whose titles contain the term, when you don't know a reference. After you allow it, prints up to 20 of them with their references and field names, never values. Every search asks. Exits 77 if you deny it. Only where 1Password is. |
| `credlock forget [--account NAME] [REF…]` | Forget the approvals for these references now, or for the `op://` variables in the environment if none are named. Without an account, in every account. A machine that asks a Mac keeps no approvals of its own to forget: use `--ttl` there. |
| `credlock status` | Whether the helper is running, and what it holds: references and time left, never values. |
| `credlock clear` | Forget every approved secret. |
| `credlock stop` | Stop the helper, which forgets everything. |
| `credlock hub [on \| off \| status \| forget HOST]` | On a Mac: let paired machines on your tailnet ask it ([above](#other-machines-on-your-tailnet)). `off` also stops the helper, forgetting every approval, and deletes the mirror. |
| `credlock hub mirror [--account NAME] [--reason TEXT] [REF…]` | On a Mac in hub mode: keep a copy of these secrets, served to any paired machine without asking 1Password, still after your Allow ([the mirror](#keeping-a-copy-for-paired-machines-the-mirror)). On its own, copies again what an upgrade left unreadable. |
| `credlock hub unmirror [REF…]` | Drop these copies, or with none, delete the mirror and its key. |
| `credlock pair [--forget] MAC` | On a machine without 1Password: pair with a Mac in hub mode, or forget its key after credlock was reinstalled there. |

## How it works

- `credlock run` finds the `op://` variables in its environment and sends them,
  with the reason, command, directory and account, to a per-user helper over a
  unix socket. It starts the helper if it isn't running.
- The helper checks with the kernel that the caller is the same user, then
  answers what it already holds. Anything new goes to the approval window, one
  at a time: a native window, AppKit on a Mac and GTK 4 on Linux, that the
  helper opens in a child process.
  Deny is the default. Esc denies and Return does nothing, so typing that lands
  on the window can't approve anything. Allow takes a mouse click, and ignores
  clicks for its first second on screen, so a click meant for another window
  can't land on it. A window left unanswered for two minutes counts as a
  denial, and one that fails or crashes never counts as Allow.
- On Allow, it resolves every missing reference in one `ResolveAll` call, in a
  resolver process for that account. The 1Password SDK can reach only one
  account per process, so each account the helper uses gets its own
  ([#8](https://github.com/cdmckay/credlock/issues/8)). The 1Password app
  shows its own approval only when its session for a resolver has lapsed,
  after ten idle minutes. A resolver that doesn't answer within three minutes,
  as when 1Password is locked, is stopped and replaced.
- The client then replaces itself with the command, holding the secrets.
- While the helper holds secrets, a key in the menu bar shows how many. It
  gets an orange dot for a few seconds whenever secrets are read, cached or
  not. Its menu is the access log, the held secrets with the time each has
  left, and Forget and Stop. It runs as another child of the helper, and is
  sent names, references and times, never values. The log shows the last
  five uses, each as what it was for, in the requester's words, then which
  secrets it used and whether you were asked, and up to 25 before them
  under Earlier. A use's command is in its submenu, and so is what went
  back, by name, for a search or a request that failed after you allowed
  it: the items a search found and their field names, or what the error
  said. The key stays for an hour after one, even with nothing held.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/menubar-icon-dark.png">
    <img src="docs/images/menubar-icon-light.png" width="260" alt="The menu bar icon: a key and the number 4 at rest, and the same key with an orange dot on its corner while secrets are being read.">
  </picture>
- The helper keeps values in memory only (the mirror's copies aside: they're
  on disk, encrypted, and read for each use), drops each an hour after its last use
  or a day after its approval, sooner if a run asked for less with `--ttl` or
  it was forgotten, and exits after an idle hour, unless hub mode is on.
- Other programs running as you can't read a running helper's memory: on a
  Mac, macOS doesn't let them without root or a debugger you allow, and on
  Linux, credlock's processes make themselves undumpable. On a Mac, the Nix
  and Homebrew builds are also signed with the hardened runtime, so a Mac
  with System Integrity Protection on, as Macs ship, loads no library named
  in `DYLD_INSERT_LIBRARIES` into their processes (tested) and lets no
  debugger attach to them. A Mac with it off doesn't enforce that: GitHub's
  macOS runners, which run that way, load the library anyway. Other builds,
  and Linux's, can be started with another program's code inside. None of this keeps such programs away from your
  secrets: they can stand in for credlock instead ([Limits](#limits)).

The socket lives in `~/Library/Caches/credlock` on a Mac, and in
`$XDG_RUNTIME_DIR/credlock` on Linux, a directory credlock keeps at
mode 0700 and refuses to use if anyone else owns it.

## Limits

- Within its hour, an approved secret is served to any process running as you,
  without a prompt. Approvals are not tied to one command. `--ttl` and
  `credlock forget` make that time shorter, but anything running as you can
  use the secret until then.
- **Known attack vector: any app with macOS Accessibility permission can click
  Allow for you.** An agent running inside such an app could approve its own
  request. Without that permission, macOS refuses scripted clicks and keystrokes
  and drops synthetic mouse events (tested), so keep terminals, IDEs and agent
  hosts out of System Settings → Privacy & Security → Accessibility. A planned,
  optional fix is to require a security-key tap after Allow
  ([#1](https://github.com/cdmckay/credlock/issues/1)).
- The window records your consent. It is not a barrier against malware already
  running as you, which could read the environment of the command you
  approved.
- **Mirrored secrets are on disk, outside 1Password.** They're encrypted,
  and the key is in the login keychain, but 1Password's lock, its
  auto-lock, and losing access to the vault don't reach them until they
  expire, 30 days after their last refresh. The login keychain stays open
  while the screen is locked (tested), which is how the hub serves them
  while you're away.
- **Every paired machine can ask for every mirrored secret.** The copies
  aren't kept per machine, so anything that can use a paired machine's key,
  such as root there or a program running as its paired user, can ask for
  any of them while 1Password is locked. Each request still opens the
  window, which names the machine as Tailscale verified it, and needs your
  Allow.
- **A program running as you can lose the mirror's copies, and read what
  they are.** It can delete the mirror or its key, or write over the key,
  which loses the copies until you copy them again; requests go to
  1Password meanwhile. It can't read the key, and credlock never uses one it
  didn't make (tested with a build signed again), nor one in another
  keychain: changing which keychains macOS searches doesn't reach it (tested
  with `HOME`, where macOS looks for that list, pointed elsewhere). It can
  also read the file's list of which references are mirrored, and change
  it, which changes only what `credlock hub mirror` on its own offers to
  copy again, in its window.
- **Known attack vector: a program running as you can swap the login
  keychain file.** `~/Library/Keychains/login.keychain-db` is yours, so a
  program running as you can put a keychain whose password it knows in its
  place. The mirror's key isn't in it, so the copies are lost, as after an
  upgrade, and the next `credlock hub mirror` makes a new key in that
  keychain, where the program can read it and the copies sealed with it.
  Every app loses your login keychain while the swap lasts, which shows.
  Nothing lets credlock check the file: its password is your login
  password, which credlock never sees.
- **Why an upgrade costs a copy: macOS's keychain dialog.** A build that
  can't read a keychain item can ask macOS for it, in a dialog that names
  the program asking and wants your login password. Any program can show
  one naming credlock, so trusting it would teach you to type your password
  for whoever asks. And any program running as you can write over the item
  without a dialog, so a key that came back through one could be a key that
  program planted. So credlock never shows that dialog, makes a new key
  whenever it can't read the old one, and copies from 1Password again after
  your Allow. **If macOS asks for your password on credlock's behalf, deny
  it** (from macOS's Security source, and tested with dialogs off;
  [#37](https://github.com/cdmckay/credlock/issues/37)).
- **Known attack vector: a program running as you can stand in for
  credlock.** It can run credlock's resolver itself (`credlock __resolver
  ACCOUNT`, which answers any reference it is sent) and fetch any secret it
  can name with no credlock window, with only 1Password's own prompt, which
  names credlock, in its way. Or it can stop the helper, as `credlock stop`
  lets any program running as you, and listen on the helper's socket in its
  place: the client doesn't check what answers there, so that program would
  see every secret you approve from then on. Neither needs code inside
  credlock's processes, so the hardened runtime doesn't stop them. It can
  also edit the account list a hub remembers (`accounts.json` in the state
  folder), so that a name another machine gives resolves to a different one
  of your accounts, under a label of its choosing.
- On a Mac, a build without the hardened runtime, such as `go install`'s or
  a Homebrew install from before the formula signed it, loads whatever
  library `DYLD_INSERT_LIBRARIES` names (tested), so a program running as you
  can also run its own code inside credlock's processes. The Nix and
  Homebrew builds refuse the library where macOS enforces the hardened
  runtime (above), and `scripts/check-hardened.sh` checks it, or only the
  signature where macOS doesn't. But that program could still run a copy of
  credlock signed without the hardened runtime, so this only keeps code out
  of the binary you installed.
- The hardened builds leave library validation off, because the resolver
  loads 1Password's own library, which AgileBits signs, and the Nix build
  links `libresolv` from the Nix store. So credlock doesn't check those
  libraries' signatures, as before: whoever can replace them can run code in
  it. The 1Password SDK takes the app's library from
  `/Applications/1Password.app`, or from `~/Applications/1Password.app` if
  it isn't there.
- Dropping a secret, because it expired or was forgotten or cleared, stops the
  helper serving it but doesn't erase it. Go can't wipe a string, so copies
  stay in memory the helper has freed until that memory is reused. Only
  something that can read the helper's memory could find them.
- The command you approve can do anything with the secrets it receives, as with
  `op run`.
- Allowing a reference whose field doesn't exist tells the requester the names
  and types of that item's fields (never their values). The window shows the
  item, so you know which one, but not that its field names will follow.
- Allowing a search tells the requester the titles, references and field
  names of up to 20 items whose titles contain its term, and how many more
  match. The window shows the term and says this, but not which items will
  match: you see those only afterwards, in the access log, and only while
  the search is among its last 30 uses. A short, common
  term such as `ap` can match much of an account. The window shows it, but
  credlock refuses only terms under two characters.
- **Hub mode needs Tailscale** on every machine involved, in one tailnet.
- **Other machines, in hub mode:** root on a paired machine, or another
  program running as you there, can use your credlock key. Any device in the
  tailnet can put up pairing windows, five an hour per machine, and the user
  name in them is what that machine reports. The count starts again if the
  helper restarts. A four-digit code leaves something in the middle of a
  pairing a 1 in 10,000 chance per window, so check the device the window
  names too. A machine's first contact with a Mac (`credlock pair`, a
  first request through `[client] hubs`, or pairing again after `credlock
  pair --forget`) trusts the Mac that answers, as SSH trusts a new host:
  pair only when the Mac's window shows your terminal's code, and if no
  window appeared, don't trust it. A machine remembers a Mac's key under
  the name it used, so name each Mac the same way everywhere: another name
  for it in `[client] hubs` (its full MagicDNS name, or an address) is a
  first contact too, and one with no window to check, since the Mac already
  knows the machine. The Mac has to be awake, on the tailnet, with hub mode
  on.
- **On Linux, the window needs Wayland,** which keeps other programs from
  clicking in it or reading it. Under X11 it refuses to show. Allow can't be
  focused or pressed from the keyboard, and it is left out of the
  accessibility interface (AT-SPI), which on Linux any program running as
  you can drive without asking (tested: none of the window's 162 actions
  presses it). Deny stays in it.
- **On Linux, the window is open to other programs running as you for its
  first moments,** about a tenth of a second while GTK starts and asks the
  desktop for its settings, before it shows anything, then it makes itself
  undumpable like the rest of credlock. Where Yama's `ptrace_scope` is 1, as
  on most distributions, only the window's parents could attach to it then;
  where it is 0, any program running as you could, as it could to the desktop
  itself.
- **Known attack vector on Linux: a program running as you can point the
  helper at a display of its own.** The helper shows its window on the
  display in the systemd user manager's environment, which such a program
  can change (`systemctl --user set-environment`), then restart the helper,
  and click Allow in a compositor it runs itself. Where no panel shows tray
  icons, uses aren't shown as they happen. Without systemd, the helper
  starts with the caller's environment, its display included. Either way,
  the same program can set `LD_PRELOAD` and run its own code inside the
  helper: Linux has nothing like the Mac's hardened runtime to refuse it.
- **On Linux, any program running as you can press the tray menu's items**
  over D-Bus, as the session bus lets it. They only ever take access away:
  forget a secret, forget all, stop the helper, dismiss alerts.

## Releases

credlock uses [Semantic Versioning](https://semver.org). What changed in each
release is in [CHANGELOG.md](CHANGELOG.md), and how a release is cut is in
[RELEASING.md](RELEASING.md).

## License

GPL-3.0-or-later, with an additional permission to link against the 1Password
SDK and its compiled core. See [LICENSE](LICENSE) and
[LICENSE-EXCEPTION](LICENSE-EXCEPTION).

The tray icon's key on Linux is Adwaita's `dialog-password-symbolic`, by the
[GNOME Project](https://www.gnome.org), used under the GNU LGPL v3.
