# ICQ Client Setup

This guide explains how to install and configure ICQ clients for Open
OSCAR Server.

Open OSCAR supports a majority of ICQ clients released over the years, including
the UDP-based Mirabilis versions from the late 1990s and the OSCAR-based releases
that followed. Setup differs by era: pre-OSCAR clients (98/99) use the legacy UDP
protocol, while ICQ 2000x and later use the OSCAR protocol.

- [ICQ 98a, 99a, 99b (pre-OSCAR)](#icq-98a-99a-99b-pre-oscar)
- [ICQ 2000b](#icq-2000b)
- [ICQ 2001 & 2002](#icq-2001--2002)
- [ICQ 2003, 4 & 5](#icq-2003-4--5)

## ICQ 98a, 99a, 99b (pre-OSCAR)

This guide explains how to install and configure **ICQ 98a**, **ICQ 99a**, or
**ICQ 99b** for Open OSCAR Server using the legacy ICQ protocol (v3-v5 over
UDP).

> These clients use the legacy ICQ protocol, which is different from the OSCAR
> protocol used by ICQ 2000b and later. The server must have legacy ICQ support
> enabled (`ICQ_LEGACY_ENABLED=true`, which is the default).

### Protocol Versions

| Version | Clients                                                                                                       | Status                                                     |
|---------|---------------------------------------------------------------------------------------------------------------|------------------------------------------------------------|
| V5      | ICQ 99a, ICQ 99b, ICQ 2000a Alpha                                                                             | Supported (default)                                        |
| V4      | ICQ 98a (some builds; later builds use V5)                                                                    | Supported (enable with `ICQ_LEGACY_VERSIONS=2,3,4,5`)      |
| V3      | ICQ Groupware                                                                                                 | Supported (enable with `ICQ_LEGACY_VERSIONS=2,3,4,5`)      |
| V2      | ICQ 1.111 Beta (1997, Win95/NT4 only), ICQ 1.111 Beta for Windows 3.11, open-source Centericq/CenterIM client | Supported (enable with `ICQ_LEGACY_VERSIONS=2,3,4,5`)      |
| V1      | ICQ 1.02 Beta (1996)                                                                                          | Experimental (enable with `ICQ_LEGACY_VERSIONS=1,2,3,4,5`) |

Only V5 is enabled by default. For security reasons, it's not recommended to run
V1-V4 on a public server.

V1 clients (ICQ 1.02 Beta) require Windows 95 or NT 4.0 and will not install on
later versions. V2 clients (ICQ 1.111 Beta, 1997) also require Windows 95/NT4
or Windows 3.11. The V2 protocol supports login, messaging, authorization,
presence, status changes, contact list, search, and profile updates. V2 clients
see advanced statuses (N/A, Occupied, DND) from later clients mapped to the
closest V2 equivalent (Away or DND).

### Download

Download ICQ 98a, 99a, or 99b from
[oldversion.com](https://www.oldversion.com/software/icq/) or another software
archive site. Third-party clients that use the legacy ICQ protocol (V3-V5)
should also be supported — feel free to test and report.

### Installation

#### Windows

1. **Run Installer**

   Run the ICQ installer and follow the prompts.

2. **Start Registration Wizard**

   After installation, the ICQ registration wizard will appear.

3. **Configure Server**

   Click the **For admin use** button at the bottom of the registration wizard.

   Enter the following:
    - **Server**: Your server's hostname or IP address (e.g. `127.0.0.1` for
      local testing, or your server's public IP/hostname).
    - **Port**: `4000` (the default legacy ICQ UDP port).

   Click OK to save the server settings.

4. **Complete Registration**

   Proceed through the registration wizard as normal. You can either register a
   new account or log in with an existing one, depending on your server
   configuration.

   > If `ICQ_LEGACY_AUTO_REGISTRATION=true` is set in your server config, the
   > client can create new accounts directly through the registration wizard.
   > Otherwise, create accounts via the [Management API](../api.yml) first.

#### Linux

You can run ICQ 98/99 under Linux via [WINE](https://www.winehq.org/).

1. **Install WINE**

   Install [WINE](https://wiki.winehq.org/Download) for your distribution.

2. **Run the Installer**

   ```shell
   wine icq99a.exe
   ```

3. **Configure Server**

   When the registration wizard appears, click **For admin use** and enter your
   server hostname and port `4000` as described in the Windows steps above.

4. **Complete Registration**

   Proceed through the registration wizard as normal. You can either register a
   new account or log in with an existing one, depending on your server
   configuration.

   > If `ICQ_LEGACY_AUTO_REGISTRATION=true` is set in your server config, the
   > client can create new accounts directly through the registration wizard.
   > Otherwise, create accounts via the [Management API](../api.yml) first.

### Server Configuration

The legacy ICQ server listens on UDP port 4000 by default. Key settings in
`config/settings.env`:

```dotenv
# Enable legacy ICQ protocol support
ICQ_LEGACY_ENABLED=true

# UDP listener address
ICQ_LEGACY_UDP_LISTENER=0.0.0.0:4000

# Supported protocol versions (add 2,3,4 for older clients; see above)
ICQ_LEGACY_VERSIONS=5

# Enable direct connections for following protocol versions for peer-to-peer
# communication (file transfer, direct chat). Will leak client IP address
# in presence notifications. Mixing direct connections between different ICQ
# versions can cause older clients to crash on peer-to-peer connection requests.
ICQ_LEGACY_DIRECT_CONNECTIONS=5
```

### Lists for Legacy Clients

ICQ clients up to 99a can load external programs (games, phones), servers, tips,
random chat groups and announcements from the server. The lists are empty until you add entries
with the management API:

```shell
curl -d '{"program":{"name":"Chess","kind":2,"executable":"chess.exe","command":"%i","home_page":"http://www.example.com/"}}' \
  http://localhost:8080/icq/catalog/programs
curl -d '{"text":"Press F1 for help."}' http://localhost:8080/icq/catalog/tips
curl -d '{"text":"The server moves on Sunday.","link":"http://www.example.com/","link_name":"Read more"}' \
  http://localhost:8080/icq/catalog/announcements
curl http://localhost:8080/icq/catalog/programs
curl -X DELETE http://localhost:8080/icq/catalog/programs/24
```

The programs and random chat groups that ICQ had in 1997 and 1998 can be added with
one request each:

```shell
curl -X POST http://localhost:8080/icq/catalog/programs/original
curl -X POST http://localhost:8080/icq/catalog/chat-groups/original
```

The home pages and servers of these programs are example addresses. To offer a program
with real ones, delete its entry and add it again with your addresses.

Clients load new entries when the program is started, if their option to receive
updates automatically is on. See `api.yml` for the fields of each list.

### Text Encoding

Clients before ICQ 2002 send text in the Windows code page of the computer and
don't say which one. The server takes the code page of the country in the user's
profile, and `ICBM_LEGACY_CHARSET` for countries without one of their own.
Messages and profiles are converted between users. Letters that the receiving
code page lacks are written in Latin letters.

Set the code page of a user with a computer from another country through the
Management API. It applies from the next login. Values are those of
`ICBM_LEGACY_CHARSET`, and an empty value returns to the automatic choice.
`PUT` replaces the whole profile, so send back what `GET` returns:

```shell
curl -s http://localhost:8080/user/100003/icq |
  jq '.charset = "Windows1251"' |
  curl -X PUT -d @- http://localhost:8080/user/100003/icq
```

### Relay for Direct Connections

Legacy clients send messages, chats and files to each other over TCP. The server
can carry these connections, so that clients of all versions work together:

```shell
ICQ_LEGACY_RELAY_ENABLED=true
# IPv4 address at which clients reach the server
ICQ_LEGACY_RELAY_ADVERTISED_IP=192.0.2.10
ICQ_LEGACY_RELAY_PORTS=41000-41999
```

Open the port range in the firewall. With the relay:

- Users see the address of the server in place of the address of other users. An
  [ActiveList](#activelists) is the exception.
- Messages reach a user behind a firewall or a router. A chat or a file transfer
  fails when the user who accepts it can't be reached, unless the client of the
  other user then asks for a connection in the opposite direction.
- Text, nicknames and file names are converted between code pages.
- `ICQ_LEGACY_DIRECT_CONNECTIONS` applies only between ICQ Groupware clients.
- External programs such as NetMeeting can't connect.

Users with one public address behind the same router work too. In Docker, a proxy
that hides the source address of connections prevents the relay from recognizing
the users; run the container with `network_mode: host` in this case.

### SOCKS5 Proxy

The server can run a SOCKS5 proxy for legacy clients. It leads only to this server
and needs the [relay](#relay-for-direct-connections):

```shell
ICQ_LEGACY_SOCKS_ENABLED=true
ICQ_LEGACY_SOCKS_LISTENER=0.0.0.0:1080
# IPv4 address at which clients reach the server
ICQ_LEGACY_SOCKS_ADVERTISED_IP=192.0.2.10
ICQ_LEGACY_SOCKS_PORTS=42000-42999
```

Open the TCP port of the listener and the range of UDP ports in the firewall. In the
client, choose the firewall option with a **SOCKS5** proxy and enter the address of
the server and port 1080. A user name and password are not needed.

- The server notices at once when a client is gone. Without the proxy it takes
  until `ICQ_LEGACY_SESSION_TIMEOUT`.
- Packets in the name of a user are accepted only from the address and port of that
  user's client, at the port that the proxy opened for it.
- The proxy **does not encrypt** anything, not even passwords. Use a VPN for that.
- After a restart of the server, users of the proxy have to connect again themselves.
  Most clients show "Can't connect to SOCKS server". ICQ 1.02 and 2000a Alpha still
  show "Online" and get nothing; restart ICQ 1.02.
- Clients can connect directly to the relay for chats and files, so its ports must
  stay open. Connections to ActiveLists do not use the proxy.
- The proxy does not carry direct connections between ICQ Groupware clients.

### AIM Users

Old clients know users only by number. AIM users, who have a screen name, get a
number from the range in `ICQ_LEGACY_AIM_NUMBERS` with their first message to an
old client. Old clients can answer, add the number as a contact and see whether
the user is online or away. The screen name is shown as the nickname.

- A number belongs to its screen name forever, because old clients keep their
  contacts by number. Nobody can log in with such a number or create an account
  for it.
- If `ICQ_LEGACY_AIM_NUMBERS` is missing or empty, no numbers are given out.
  Messages of AIM users without a number do not reach old clients that are
  online, and those stored for later show the sender as number 0.
- A search for a nickname finds the AIM user with exactly this screen name, if no
  other field is filled in. The user gets a number if they have none.
- Chats, file transfers and authorization requests do not reach AIM users.

### ActiveLists

ICQ 99b and 2000a have ActiveLists: moderated groups with a member list, messages
to all members and news. A list runs on the computer of its owner, in the separate
program ICQ ActiveList Server. This server keeps the directory of the lists and
reports which of them are online.

- The owner registers the list in ICQ ActiveList Server with their UIN and
  password. The list gets a number of its own. This needs
  `ICQ_LEGACY_AUTO_REGISTRATION=true`.
- Set the server address in ICQ ActiveList Server as in the ICQ client. When its
  installer was not run, the values `DefaultHost` and `DefaultPort` must be created
  in the registry key `HKEY_CURRENT_USER\Software\Mirabilis\ActiveList\DefaultPrefs`.
- Users find lists with **Services > ICQ ActiveList > Find/Add an ICQ ActiveList**. A
  search by title finds only the exact title; add `*` for titles that begin with a text.
- Members connect to the computer of the owner over UDP. Its port must be reachable
  from the internet, so choose a static port in the program.
- Members see the IP address of the owner's computer and the owner sees theirs, also
  when the relay is on.
- When an existing list is registered on another computer, ICQ ActiveList Server gets
  its details from the directory, but not the member requirements, members and news.
  Enter the requirements again.
- ICQ 2000a Alpha shows the description and homepage of a list only after joining it.

```shell
curl http://localhost:8080/icq/activelist
curl -X DELETE http://localhost:8080/icq/activelist/100020
```

### Usage Statistics

Legacy clients report once a day how many messages, files, chats and other events
the user sent and received. Set `ICQ_LEGACY_USAGE_STATISTICS=true` to store the
reports with the UIN for up to a year. Reports of users who refused to take part
in the anonymous survey of their client are not stored. ICQ 99b has no such
question, so all its reports are. ICQ 1.02 and 2000a send none.

```shell
curl http://localhost:8080/icq/usage          # totals by day
curl http://localhost:8080/icq/usage/100001   # reports of one user
curl -X DELETE http://localhost:8080/icq/usage
```

### Departments

ICQ Groupware clients can show the department of a user and search for its members.
Switch the list on and fill it with the management API:

```shell
export ICQ_LEGACY_DEPARTMENTS_ENABLED=true
```

```shell
curl -X PUT http://localhost:8080/icq/department \
  -d '[{"code":1,"name":"Sales"},{"code":2,"name":"Support"}]'
```

Clients get a changed list at their next login. Other ICQ versions show the name of
the department in the work details.

### Broadcasts

Users of ICQ Groupware can send a message to everyone or to a department. The menu
item **Broadcast** needs a permission, which takes effect at the next login of the
user. Read the profile of the user with `GET /user/{screenname}/icq`, set
`can_broadcast` to `true` and send it back with `PUT`.

- **Online User Only** reaches the users who are online. Clients of other ICQ
  versions show it as a system message, and ICQ 2000a Alpha as an ordinary message.
  AIM and ICQ 2000b or later don't get it.
- **Offline or Online Users** is also stored for a year. Groupware clients fetch
  missed broadcasts after the login, but only if they have already shown one before.
- The administrator can store a broadcast with `POST /icq/broadcast`. Groupware
  clients ask for it within an hour.

`ICQ_LEGACY_BROADCAST_ENABLED=false` switches broadcasts off.

### Requests for an Account

ICQ Groupware cannot create an account. Its users can only ask the administrator for
one, which has to be switched on:

```shell
export ICQ_LEGACY_REGISTRATION_REQUESTS=true
```

`GET /icq/registration` lists the requests. Create the account with a number and a
first password, and tell both to the user:

```shell
curl -X POST http://localhost:8080/icq/registration/1/accept \
  -d '{"uin":100050,"password":"secret"}'
```

The client asks the user for a new password at the first login. To refuse a request,
send `DELETE /icq/registration/1`. Requests are deleted after 30 days. The server takes
at most five at once from one address and keeps up to 1000.

### Future Users

When a search by email finds nobody, a client can ask to be told as soon as the
person registers, and to be added to that person's contact list. The server keeps
these requests for up to a year. It delivers the notices only to legacy clients.
The clients can also ask the server to email an invitation. The server sends no
email, although the client reports success.

### Random Chat

Users who make themselves available for random chat are found by others in the
same group. The clients connect to each other, so either the relay must be on or
`ICQ_LEGACY_DIRECT_CONNECTIONS` must contain the versions of both. Users of
ICQ 2000a Alpha find only each other.

### Docker

If running via Docker, ensure UDP port 4000 is mapped in `docker-compose.yaml`:

```yaml
ports:
  - "4000:4000/udp"
```

This mapping is included in the default `docker-compose.yaml`.

### Troubleshooting

- **ICQ 2000a Alpha stays "Online" after a server restart but gets nothing**: It
  doesn't log in again by itself. Choose **Offline/Disconnect**, then **Available/Connect**.
- **Client connects but nothing happens**: Verify the server shows
  `legacy ICQ server started` in the logs with the correct port and versions.
- **Connection timeout**: Check that UDP port 4000 is reachable from the client.
  Firewalls often block UDP traffic by default.
- **Registration fails**: Ensure `ICQ_LEGACY_AUTO_REGISTRATION=true` is set, or
  create the account via the [Management API](../api.yml) before logging in.
- **File transfer / direct chat not working**: Turn on the
  [relay](#relay-for-direct-connections), or enable direct connections for the
  client's protocol version: `ICQ_LEGACY_DIRECT_CONNECTIONS=5` (or `3,4,5`).

## ICQ 2000b

This guide explains how to install and configure **ICQ 2000b** for Open OSCAR
Server.

> ICQ 2000b has a quirk that must be addressed post-installation via the
> Windows Registry for proper operation. Do not set the server hostname through
> the registration wizard — see [Post-install Configuration](#post-install-configuration).

These clients store your contact list locally on the client. ICQ 2000b runs on
native Windows and under [WINE](https://www.winehq.org/) on Linux and macOS
(via [Sikarugir](https://github.com/Sikarugir-App/Sikarugir)).

Installation guides are available for the following operating systems:

- [Windows](#windows-1)
- [Linux](#linux-1)
- [macOS (Intel & Apple Silicon)](#macos-intel--apple-silicon)

### Installation

#### Windows

1. **Download ICQ**

   Download ICQ 2000b from [archive.org](https://archive.org/details/icq2000b_202206).

2. **Run Installer**

   Run the ICQ installer.

3. **Close the Registration Window**

   Once installation is complete, you'll be greeted by an ICQ registration window.
   *Do not complete the registration wizard.* Close the window and move on to
   the [post-installation steps](#post-install-configuration).

    <p align="center">
       <img width="400" alt="screenshot of ICQ registration window" src="https://github.com/user-attachments/assets/b5684b93-02b0-4314-adfa-16ea9826cf69">
    </p>

#### Linux

You can run ICQ 2000b under Linux via [WINE](https://www.winehq.org/).

1. **Download ICQ**

   Download ICQ 2000b from [archive.org](https://archive.org/details/icq2000b_202206).

2. **Install WINE**

   Run and install [WINE](https://wiki.winehq.org/Download).

3. **Run the Installer**

   Start the ICQ installer under WINE from a terminal:
   ```shell
   wine icq2000b.exe
   ```

4. **Close the Registration Window**

   Once installation is complete, you'll be greeted by an ICQ registration window.
   *Do not complete the registration wizard.* Close the window and move on to
   the [post-installation steps](#post-install-configuration).

    <p align="center">
        <img width="400" alt="screenshot of ICQ registration window" src="https://github.com/user-attachments/assets/d9820dc6-c29b-4ff6-9dfe-5a6bcd9effc5">
    </p>

#### macOS (Intel & Apple Silicon)

Windows ICQ 2000b can run on modern macOS (including the Apple Silicon platform) without a VM
using [Sikarugir](https://github.com/Sikarugir-App/Sikarugir), a wrapper for WINE.

1. **Install Sikarugir**

   Install Sikarugir via homebrew:

   ```shell
   brew install --cask Sikarugir-App/sikarugir/sikarugir
   /usr/sbin/softwareupdate --install-rosetta --agree-to-license # apple silicon only
   ```

2. **Create a Blank Application Wrapper**

   Launch `Sikarugir Creator`. Install the latest engine and create a new blank
   wrapper for installing ICQ.

   Generating the wrapper might take 1-2 minutes, and the application might not
   respond during this time. Once complete, click `View wrapper in Finder`.

   <p align="center">
      <img width="516" height="600" alt="screenshot of wrapper generator window" src="https://github.com/user-attachments/assets/578e9a35-e97e-4c14-bde8-8913b86551a7">
   </p>

3. **Install ICQ into the Application Wrapper**

   Launch the wrapper from the Finder window. Select `Install Software`.

   <p align="center">
      <img width="797" height="485" alt="screenshot of wrapper launcher" src="https://github.com/user-attachments/assets/6c9a2bbb-b28a-4437-ba4a-a8f866e58dd0">
   </p>

   Select `Choose Setup Executable` and open the ICQ installer executable.

   <p align="center">
      <img width="715" height="464" alt="screenshot of choosing executable" src="https://github.com/user-attachments/assets/8d2c8fb5-87cf-4f0a-b44c-3d437a779257">
   </p>

4. **Run the Installer**

   Complete the ICQ installation wizard.

5. **Close the Registration Window**

   Once installation is complete, you'll be greeted by an ICQ registration window.
   *Do not complete the registration wizard.* Close the window and move on to
   the [post-installation steps](#post-install-configuration).

    <p align="center">
       <img width="400" alt="screenshot of ICQ registration window" src="https://github.com/user-attachments/assets/b5684b93-02b0-4314-adfa-16ea9826cf69">
    </p>

### Post-install Configuration

In this step, we'll replace ICQ's default server hostname with your Open OSCAR
Server's hostname in the Windows Registry.

> Do not attempt to set the ICQ hostname via the registration wizard. If you do
> this, a bug will surface that prevents the client from "remembering" settings
> such as saved passwords and OSCAR hostname.

1. **Open Registry Editor**

    - Windows
        - Open the Run dialog <kbd>⊞ Win</kbd> + <kbd>`R`</kbd>.
        - Enter `regedit` and click `OK`.
    - Wine (Linux)
        - Open a terminal.
        - Run `wine regedit` in a terminal.
    - Sikarugir (macOS)
        - Open Finder and go to `~/Applications/Sikarugir/`.
        - Right-click your ICQ wrapper (e.g. `icq2000b.app`) and select **Show Package Contents**.
        - Open `Contents` → `Configure.app`.
        - Click `Tools` → `Registry Editor (regedit)`.

2. **Open Default ICQ Settings**

   Navigate to `HKEY_CURRENT_USER\Software\Mirabilis\ICQ\DefaultPrefs`.
   <p align="center">
      <img width="500" alt="screenshot of regedit" src="https://github.com/user-attachments/assets/02b20e3a-769c-4c69-bbf5-395684d8f30f">
   </p>

3. **Configure OSCAR Host**

    - Double-click the `Default Server Host` registry entry.
    - Set `Value data` to the hostname from `OSCAR_ADVERTISED_LISTENERS_PLAIN` found in Open OSCAR Server
      configuration `config/settings.env`. For example, if `OSCAR_ADVERTISED_LISTENERS_PLAIN=LOCAL://127.0.0.1:5190`,
      use `127.0.0.1`.
    - Click OK.

   <p align="center">
      <img width="325" alt="screenshot editing Default Server Host in regedit" src="https://github.com/user-attachments/assets/ebcf66fa-1841-41f7-986a-90b24dd0a94d">
   </p>

4. **Configure Server Port (uncommon)**

   Only change this value if your server does not listen on the default OSCAR
   ports.

    - Double-click the `Default Server Port` registry entry.
    - Tick the `Decimal` radio button.
    - Set `Value data` to the port number from `OSCAR_ADVERTISED_LISTENERS_PLAIN` found in Open OSCAR Server
      configuration
      `config/settings.env`. For example, if `OSCAR_ADVERTISED_LISTENERS_PLAIN=LOCAL://127.0.0.1:5190`, use `5190`.
    - Click OK.

   <p align="center">
      <img width="325" alt="screenshot editing Default Server Port in regedit" src="https://github.com/user-attachments/assets/11a3efff-40f1-4f1d-b88a-9c78fddb9c3d">
   </p>

5. **Exit Registry Editor**

   Client configuration is complete. Close the Registry Editor.

### First Time Login

Start ICQ and complete the first-time registration wizard. Start by selecting `Existing User`.

> Do not try to create a new user in the registration wizard. To create a new user in Open OSCAR Server, follow account
> creation steps in
> the [server quickstart guides](https://github.com/mk6i/open-oscar-server?tab=readme-ov-file#-how-to-run).

   <p align="center">
      <img width="400" alt="screenshot of ICQ registration wizard" src="https://github.com/user-attachments/assets/48c666a8-04c8-4b48-a86a-fc52e8a9af41">
   </p>

Enter ICQ user credentials. If `DISABLE_AUTH=true` in your server config (the
default in generated `config/settings.env`), you can enter any UIN and password.
For production, create accounts first and set `DISABLE_AUTH=false`. Click next
on the remaining screens until the wizard is finished.

<p align="center">
   <img width="400" alt="screenshot of ICQ registration wizard" src="https://github.com/user-attachments/assets/7520db7c-0512-42d1-88f3-e3f8f9d5eaec">
</p>

You should now be able to connect to Open OSCAR Server using ICQ 2000b.

## ICQ 2001 & 2002

This guide explains how to install and configure **ICQ 2001** and **ICQ 2002**
for Open OSCAR Server.

> Unlike ICQ 2000b, these clients store your contact list on the server rather
> than locally on the client. They also do not run reliably under WINE — use
> native Windows.

> Create accounts via
> the [server quickstart guides](https://github.com/mk6i/open-oscar-server?tab=readme-ov-file#-how-to-run)
> before signing in, unless `DISABLE_AUTH=true` in your server config.

1. **Download and install ICQ**

    - [ICQ 2001b](https://www.oldversion.com/software/icq/icq-2001b/)
    - [ICQ 2002a](https://www.oldversion.com/software/icq/icq-2002a/)

2. **Start as an existing user**

   You'll be greeted with a setup wizard.

   <p align="center">
      <img width="514" alt="ICQ 2002 setup wizard — existing user" src="https://github.com/user-attachments/assets/bc3493e7-d4e0-4ad8-acb7-63f0f7fa511a" />
   </p>

3. **Enter ICQ number and password**

   Enter your UIN and password.

   <p align="center">
      <img width="513" alt="ICQ 2002 setup wizard — UIN and password" src="https://github.com/user-attachments/assets/4e8749b7-9be6-4cd8-bb6d-44cd894691e0">
   </p>

4. **Wait for connection timeout**

   The setup wizard will attempt to connect to the default ICQ servers that no longer exist. Wait for the wizard to time
   out, then click `Connection Settings`.

   <p align="center">
      <img width="513" alt="ICQ 2002 setup wizard — connection timeout" src="https://github.com/user-attachments/assets/033b6688-ec7b-4e2a-ae77-56c07ded5e2f">
   </p>

5. **Enter Open OSCAR Server hostname and port**

   Set the hostname and port from `OSCAR_ADVERTISED_LISTENERS_PLAIN` in
   `config/settings.env`. For example, if
   `OSCAR_ADVERTISED_LISTENERS_PLAIN=LOCAL://127.0.0.1:5190`, set host to
   `127.0.0.1` and port to `5190`.

   <p align="center">
      <img width="514" alt="ICQ connection settings dialog" src="https://github.com/user-attachments/assets/0580d0c7-bdc2-4850-a305-3cf3e8955308">
   </p>

6. **Continue setup**

   Click through the remaining wizard screens until setup is complete.

   <p align="center">
      <img width="513" alt="ICQ 2002 setup wizard — final screen" src="https://github.com/user-attachments/assets/17d0bcb4-9782-4d13-aa87-1ad62323b974">
   </p>

You should now be able to connect to Open OSCAR Server using ICQ 2001 or 2002.

## ICQ 2003, 4 & 5

This guide explains how to install and configure **ICQ 2003**, **ICQ 4**, and **ICQ 5** for Open OSCAR Server.

> These clients store your contact list on the server
> rather than locally on the client. They also do not run reliably under WINE —
> use native Windows.

> Create accounts via
> the [server quickstart guides](https://github.com/mk6i/open-oscar-server?tab=readme-ov-file#-how-to-run)
> before signing in, unless `DISABLE_AUTH=true` in your server config.

1. **Download and install ICQ**

    - [ICQ 2003b](https://www.oldversion.com/software/icq/icq-2003b/)
    - [ICQ 4 Lite Edition](https://archive.org/details/tucows_283618_ICQ_4_Lite_Edition_with_Xtraz) (other ICQ 4 builds
      should work similarly)
    - [ICQ 5.1](https://www.oldversion.com/software/icq/icq-5-1/)

2. **Launch ICQ**

   At the login screen, click `Setup`.

   <p align="center">
      <img width="223" alt="ICQ 5 login screen with Setup button" src="https://github.com/user-attachments/assets/f1161ad3-d64f-4045-bfe5-79f418bb90ce">
   </p>

3. **Enter Open OSCAR Server hostname and port**

   Set the hostname and port from `OSCAR_ADVERTISED_LISTENERS_PLAIN` in
   `config/settings.env`. For example, if
   `OSCAR_ADVERTISED_LISTENERS_PLAIN=LOCAL://127.0.0.1:5190`, set host to
   `127.0.0.1` and port to `5190`.

   <p align="center">
      <img width="449" alt="ICQ server connection settings" src="https://github.com/user-attachments/assets/dc21c401-3dcd-4ee8-a586-ee620ffe7022">
   </p>

4. **Login with ICQ credentials**

   Sign in with your UIN and password. If login fails, verify the account exists
   on the server and that the hostname and port match
   `OSCAR_ADVERTISED_LISTENERS_PLAIN`.

You should now be able to connect to Open OSCAR Server using ICQ 2003, 4, or 5.