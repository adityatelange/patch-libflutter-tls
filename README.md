# patch-flutter-tls

A Python script that patches an APK's bundled `libflutter.so` files to disable Flutter's TLS verification for Android apps.

## Background

Flutter's TLS verification can cause issues when trying to intercept and analyze network traffic using tools like Burp Suite. By patching libflutter.so, you can disable TLS verification and allow these tools to intercept the traffic for analysis.

The script is based on the work of [Jeroen Beckers @TheDauntless](https://github.com/TheDauntless) at https://github.com/NVISOsecurity/disable-flutter-tls-verification. List of offsets are present [here](https://github.com/NVISOsecurity/disable-flutter-tls-verification/blob/4ac95edba90cf48bb8298e6538b6f1e923926dc6/disable-flutter-tls.js#L28-L47). Thanks to Jeroen and NVISO for their work on this topic.

Using a Frida-based approach was crashing the app and sometimes caused the device to reboot. In practice, Frida-based TLS bypass typically also requires a _rooted_ device (or other advanced instrumentation) to reliably hook the right processes/libraries at runtime.

Also, the upstream Frida script is not compatible with Frida 17.x, so I decided to create a patching script that modifies `libflutter.so` directly. This way, you can patch the file _once_ and use it on any device without needing to run a Frida script — including non-rooted devices.

> [!Note]
> After patching and signing the APK, you can capture traffic on non-rooted devices as well; as long as you can route the app's traffic through your proxy (e.g., via Wi‑Fi proxy settings, a VPN-based tunnel, or other traffic redirection).
>
> Patching `libflutter.so` for TLS verification will not make the app proxy-aware. It only disables TLS verification so HTTPS traffic can be intercepted.
> You still need to patch others aspects of the app (e.g., network configuration, certificate pinning, etc.) to ensure the app's traffic is properly routed through your proxy.

## Usage

1. Install the tool with `uv` or run it directly.

   ```sh
   uv tool install git+https://github.com/adityatelange/patch-libflutter-tls
   patch-flutter-tls com.app.apk
   ```

   Or run directly after git cloning:

   ```sh
   python3 patch_libflutter_tls.py com.app.apk
   ```

   This produces a new file next to the input:
   - `com.app_patched.apk`

   The script searches the APK for every `libflutter.so` (across all ABIs such as `arm64-v8a`, `armeabi-v7a`, `x86_64`, etc.), finds `ssl_verify_peer_cert` in each one, patches it, and writes an updated APK.

   Useful extras:

   ```sh
   # Show what would be patched (address, evidence) without writing anything
   python3 patch_libflutter_tls.py --dry-run -v com.app.apk

   # Ignore auto-detection and use the built-in byte patterns (legacy behaviour)
   python3 patch_libflutter_tls.py --pattern-only com.app.apk

   # Both: auto-detected target + built-in patterns
   python3 patch_libflutter_tls.py --also-patterns com.app.apk
   ```

2. (Optional but recommended) Patch `network-security-config` to trust user-installed certificates.

   Disabling Flutter TLS verification alone is often not enough for interception workflows.
   You should also patch the app's `network-security-config` and allow `user` certificates.
   I recommend using [patch-netsec-conf](https://github.com/adityatelange/patch-netsec-conf) for this step.

   This producea a new file next to the input:
   - `com.app_patched_nons.apk`

3. Sign the patched APK using your preferred signing tool.

   > Any APK modification invalidates the original signature. You must re-sign before installing.
   > I recommend using [APK Explorer & Editor (AEE)](https://github.com/apk-editor/APK-Explorer-Editor) for this step.

## How the target is found (no per-version patterns)

Earlier versions shipped a hardcoded byte pattern per ABI, which broke every
time Flutter upgraded its bundled BoringSSL. The script now locates
`ssl_verify_peer_cert` semantically, straight from the binary:

1. **Reason codes are read from the build itself.** BoringSSL keeps its reason
   strings in a sorted table (`kOpenSSLReasonValues`, packed as
   `lib << 26 | key << 15 | offset`) pointing into the NUL-separated
   `kOpenSSLReasonStringData` blob. Both live in `.rodata`, so the numeric value
   of `SSL_R_CERTIFICATE_VERIFY_FAILED`, `SSL_R_OCSP_CB_ERROR` and
   `SSL_R_SERVER_CERT_CHANGED` is recovered for *whatever* revision is in the
   APK — those numbers shift over time, so they are never hardcoded.
2. **Error call sites are recovered.** `OPENSSL_PUT_ERROR(SSL, reason)` always
   compiles to `ERR_put_error(lib, reason, __FILE__, __LINE__)`. The disassembly
   is scanned for those calls, resolving argument registers (and cdecl stack
   arguments on x86), pc-relative string materialisation (`adrp`/`add`,
   `ldr` literal + `add pc`, `lea rip`) and LLVM's outlined `__FILE__` helpers
   (`adrp x2, file; add x2, x2, lo; mov w0, #16; ret`).
3. **Sites are grouped into functions** using the ELF unwind tables
   (`.eh_frame_hdr`, `.ARM.exidx`). `ssl_verify_peer_cert` is the only function
   in `ssl/handshake.cc` raising `CERTIFICATE_VERIFY_FAILED` +
   `OCSP_CB_ERROR` (plus `SERVER_CERT_CHANGED`, the renegotiation check that
   opens the function on newer engines).
4. **The entry is patched** with the architecture's `return ssl_verify_ok`
   stub, and the candidate must be unique and look like a real function entry.

If any step is inconclusive (no unwind tables, no unique candidate, reason
table stripped, Capstone missing…), the script says why and falls back to the
built-in byte-pattern table. `--dry-run -v` prints the address and the evidence
that was used, which is usually what you want to eyeball first.

## Options

```sh
$ python3 patch_libflutter_tls.py -h
usage: patch_libflutter_tls.py [-h] [--pattern-only] [--also-patterns]
                               [--dry-run] [--force-arch {arm,arm64,x64,x86}]
                               [-v]
                               apk_path

Patch APK files to disable Flutter TLS verification.

positional arguments:
  apk_path              Input APK file path

options:
  -h, --help            show this help message and exit
  --pattern-only        skip automatic detection and use the built-in byte patterns
  --also-patterns       apply the built-in byte patterns in addition to the
                        auto-detected target
  --dry-run             analyse the APK and report what would be patched, write nothing
  --force-arch {arm,arm64,x64,x86}
                        ignore the ELF machine field and use this architecture
  -v, --verbose         verbose analysis output
```

## Disclaimer

> [!WARNING]
> This script is intended for educational and testing purposes only. Use it responsibly and ensure you have permission to modify the APKs you are working with. The author is not responsible for any misuse of this script.

This script may not work with all versions of Flutter or all devices, and it may cause instability in the app. Use it at your own risk.
