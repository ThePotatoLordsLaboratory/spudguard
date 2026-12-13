# Use SpudGuard from a Windows PC

[Documentation index](INDEX.md) · [Device access](public/DEVICE-ACCESS.md) · [Upcoming updates](UPCOMING-UPDATES.md)

A Windows 10 or 11 desktop or laptop can open the Linux manager’s console in a browser. The pages work without JavaScript. A successful sign-in proves you can reach the console. To find out what the router and resolver can see of this PC, complete [the coverage check](#check-one-pc-on-one-network) separately.

**Endpoint status** — SpudGuard 1.0.0 has native sensors for Linux only. On Windows it offers the browser console and network coverage. The native Windows sensor, `spud-win-agent`, is [proposed for v1.1](UPCOMING-UPDATES.md#native-sensors-for-other-systems). Network summaries cannot show Windows processes, file changes or endpoint events. Keep existing endpoint protection in place.

## Before the walkthrough

Use a supported, patched PC and a private browser session on a device you control. Ask the operator for the approved SSH account, manager name, host-key fingerprint and console port, or for the private HTTPS address. Keep the terminal, addresses, sign-in tickets and network records out of screenshots.

The Linux side needs the **live** console with `operator_store` configured. With the [guided installer](public/LINUX-INSTALL.md), choose `manager-gateway` and finish configuring and starting `spudguard-shadow-console.service` first. The separate `console` role displays offline snapshots. The examples below follow the setup guide’s `127.0.0.1:8611`. The example configuration file uses port `8788`. Read the active `bind` first and use the actual port everywhere. Keep the listener on loopback.

## Choose one connection

### SSH from Windows Terminal

1. Open PowerShell, either on its own or in Windows Terminal. Check for the client with `Get-Command ssh.exe` and `ssh.exe -V`. If absent, install **OpenSSH Client** in Windows Optional Features using [Microsoft’s instructions](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse). The PC needs no SSH server.
2. Substitute your approved login and manager name. Compare the first host fingerprint with the operator’s independent record. Stop on a mismatch or changed key.
3. Leave this [local forward](https://man.openbsd.org/ssh#L) open. A quiet tab is normal.

   ```powershell
   ssh.exe -N -T -o ExitOnForwardFailure=yes -L 127.0.0.1:8611:127.0.0.1:8611 you@manager.example.test
   ```

4. Open **http://127.0.0.1:8611/sign-in** in the browser. The local HTTP connection travels inside SSH. Using `localhost` or a different port can fail the console’s Host check. If the tunnel reports a bind failure, stop before entering a ticket. Use this route only on a trusted PC. Browser cookies for the loopback address can also reach other services on that address, even on different ports.

For a shortcut, add the following block to the [user configuration file](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration#openssh-configuration-files) at `$HOME\.ssh\config` without overwriting existing entries. Save it as plain text with no `.txt` suffix. Substitute the same login, host and ports.

```sshconfig
Host spudguard-console
    HostName manager.example.test
    User you
    LocalForward 127.0.0.1:8611 127.0.0.1:8611
    ExitOnForwardFailure yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

Next time run `ssh.exe -N -T spudguard-console`. Keep the original tab closed when using the shortcut, so only one tunnel owns the port.

### Private HTTPS over a VPN

1. Connect to the approved WireGuard, Tailscale or other private VPN. The operator must first configure a VPN-only HTTPS proxy in front of the loopback console. Use a trusted certificate for the exact name in `public_host`. The proxy must preserve Host, Origin, Sec-Fetch-Site and response protections, without caching or compression.
2. Check that the approved name resolves to the expected private destination. Open the supplied address, for example **https://console.example.test/sign-in**. Stop on any certificate warning, public redirect or unexpected hostname.
3. Confirm the access policy excludes public traffic. Do not publish the console through a public tunnel, Tailscale Funnel or router port forward. Sign in again if you switch routes.

## Sign in to the live console

An authorized operator runs the following in a separate, private **Linux manager** terminal under the account running the live console, `spudguard-shadow`, in both guided and manual installations. Omit `sudo` in a root shell. Change to `/` first, because a root shell often starts in the private `/root`.

```sh
cd /
sudo -u spudguard-shadow /usr/local/libexec/spudguard/spudd console-ticket \
  --config /etc/spudguard-shadow/console.toml --label "Windows laptop"
```

Enter the single-use ticket from the last line in **Sign-in ticket** within ten minutes and select **Sign in**. Never put it in a URL. Open **Settings → Signed-in devices** and confirm the device label. A sign-in lasts up to 14 days, on loopback and on private HTTPS alike, and for all of it you may answer cases and unlock admin settings. After 14 days, sign in again.

If the page returns 401, have the operator check the live service and `operator_store`. For an expired or used ticket, request a fresh one. An origin error calls for checking the URL and proxy headers.

## Optional admin unlock

Viewing coverage does not require an unlock. For an attended demonstration, open **Settings → Admin settings** (`/settings#admin-access`). Use **one** configured method. If none appears, stop and have the operator review the configuration.

- **Admin key** — Enter the console’s dedicated password and select **Unlock with the key**. Keep the Windows password, PIN and SSH passphrase out of this form.
- **Authenticator code** — Enter the current six-digit TOTP from the enrolled authenticator and select **Unlock with the code**. Each accepted code works once.
- **SSH or hardware key** — Use an enrolled Ed25519 or P-256 key, or a supported OpenSSH `ed25519-sk` or `ecdsa-sk` FIDO2 key. The operator must already have the corresponding public key in `admin_ssh_keys_file`. A hardware signature requires the user-presence flag. Windows Hello alone cannot unlock this form. A Hello prompt is relevant only if a separately configured local signer can produce the required OpenSSH signature. There is no browser passkey button in this release.

### Sign a challenge with a USB security key

Use a Windows OpenSSH build and provider that support your key and [`ssh-keygen -Y sign`](https://man.openbsd.org/ssh-keygen). If unavailable, use another enrolled method. Insert the key, choose **Make a text to sign**, and copy only the string starting with `spudguard-admin-unlock-v1:` from your own session. Leave out the surrounding quotes and the Unix shell command displayed on the page. The challenge expires in five minutes.

In PowerShell, set `$key` to the enrolled key handle. This example uses a [temporary file](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/new-temporaryfile) to avoid an extra newline or byte-order mark.

```powershell
$key = Join-Path $HOME '.ssh\id_ed25519_sk'
$challenge = Read-Host 'Paste only the challenge'
if ($challenge -cnotmatch '^spudguard-admin-unlock-v1:[0-9a-f]{64}$') { throw 'Check the challenge' }
$file = (New-TemporaryFile -ErrorAction Stop).FullName
try {
    [IO.File]::WriteAllBytes($file, [Text.Encoding]::ASCII.GetBytes($challenge))
    ssh-keygen.exe -Y sign -n spudguard-admin-unlock -f $key $file
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed' }
    Get-Content -LiteralPath "$file.sig" -Raw
} finally {
    Remove-Item -LiteralPath $file, "$file.sig" -Force -ErrorAction SilentlyContinue
}
```

Touch the key when prompted. Paste the entire SSH signature, including its BEGIN and END lines, into **Signature** and choose **Unlock with the signature**. Never paste the key file. A failed attempt consumes the challenge. Five wrong attempts lock all methods for 15 minutes.

Confirm **Admin unlocked**. The five-minute limit applied only to pasting the signature: the unlock now stays on for this session until you lock it, sign out, the device is revoked or the session ends, up to the 14 days of a sign-in. It permits configured settings operations only. It grants no containment approval. Choose **Lock admin settings now** when finished.

## Check one PC on one network

Use a private record for each adapter and VLAN. For a short demo, arrange an example from a completed UTC day in advance. The connection charts above the daily report show a separate rolling window. Use the dated report below them for this check. Activity during the walkthrough may appear only in the next report.

1. **Identify the connection.** On Windows, run the following locally. Record the UTC time, active adapter, current IPv4 address, physical address, gateway, resolver and DHCP lease interval. Keep the output private.

   ```powershell
   (Get-Date).ToUniversalTime().ToString('o')
   ipconfig.exe /all
   ```

   Check the [adapter details](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ipconfig) against the router’s lease history **at that time**. Match the VLAN, address and client identifier or MAC. Wi-Fi randomization, address reuse, a static assignment or a VPN can change the match. Record uncertainty if the mapping is ambiguous. This is a manual DHCP cross-check.

2. **Observe ordinary activity.** Visit an approved site that crosses the monitored router. For a DNS check, use [Resolve-DnsName](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname) with an approved test name, for example `Resolve-DnsName example.org -DnsOnly`. Record the time. A cached answer may never reach the resolver. Check the resolver’s own log for the client and time.
3. **Check the source first.** Confirm the router exports NetFlow v9 or IPFIX from the expected interface, the collector accepts it, and a matching flow with the PC’s pre-NAT address falls inside the lease interval. Sampling, missing templates and seeing only a translated gateway address limit attribution.
4. **Open Network** (`/network`). Check **Observed on … UTC** or select `/network?day=YYYY-MM-DD` for the completed day. Expand **Networks** and **Busiest devices**. Match the leased address and network, then compare **Sent** and **Received** against the router’s records. **Where data went** can help confirm a reported upload. A short list can omit a quiet PC. Under **What this cannot see → Coverage and missing time**, check the period, partial and missing slots, and traffic grouped at the limit. Mark any interval without adequate detail as unknown.
5. **Check DNS separately.** With device profiles and DNS input enabled, expand **Device personalities → DNS rows**. Check rows read, used, previously learned and refused, and whether the file was read in full. These counts cover the input as a whole. Look for the PC’s address under **Cards**. **DNS hours learned** is profile history. For the selected hour, compare the resolver log with the hourly row for that client. The page summarizes hourly observations. It does not display the raw query log or prove that one particular query was ingested. A VPN, an encrypted resolver or a shared forwarder may hide the client.
6. **Repeat for each intended VLAN and adapter.** Open **What this cannot see → Between inside networks**. If shown, compare **Pairs seen** and **Pairs with no record** with the intended network paths. “Outside the gateway’s view” identifies a blind spot. “No record in the observed slots” means the report has no matching traffic for those slots. “No verified coverage” leaves the path unknown. On a quiet segment, use a known active, authorized client and compare its lease, router export, accepted records and completed report. If another segment reports normally but this one has no matching records, mark this VLAN **unverified** and check exporter interfaces, routing, collector filters and report configuration. Same-switch traffic can bypass the router. Track IPv6 separately. Silence is insufficient evidence of safety.

| Evidence for the selected interval | Record privately |
|---|---|
| Lease matches and attributable routed traffic reaches the report | Flow visibility observed for this path and time |
| Resolver, hourly input and profile agree | DNS visibility observed for this client and time |
| Shared address, missing source, partial report or conflicting identity | Unknown, with the missing evidence named |

**“The network report is not set up” or missing DNS section** — The operator should check `network_summary_dir`, the daily report job and access to its private files. The optional `spud-network-summary` tool needs `--device-profiles-state` and `--dns-hours` for DNS profiles. `spud-dns-hours` produces completed hourly rows from supported resolver exports. These helpers may require building from the matching verified source. A base install alone provides no such feed.

When done, sign out in the browser, close the private window, then press Ctrl+C in the tunnel tab or disconnect the VPN as appropriate.
