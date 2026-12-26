<div align="center">

<img src="https://raw.githubusercontent.com/sultan-language/sultanc-vscode/main/icons/sultanc-logo.svg" alt="SultanC" width="80">

# redis

**Redis client with Arabic and English names**

<img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT">

[العربية](../../README.md) · **English**

</div>

The package holds the official source of hiredis, unmodified, and SultanC compiles it with the program, so neither the library nor a C compiler has to be installed. Every name of its interface has an Arabic name next to its original one, and the package adds no functions on top. One file is added next to it, which connects the TLS functions of its interface to the package [tls_ffi](https://github.com/supax0/tls_ffi).

## Features

- hiredis 1.5.1, the official Redis client in C
- Commands with direct replies, or several commands in a row with their replies read afterwards
- The RESP2 and RESP3 protocols, and a reply reader that works without a connection
- Asynchronous connections driven by the program's event loop
- TLS 1.3 with a check of the server's certificate and name
- 188 names of the interface, each in its own spelling and in Arabic

## Installation

With [Supax](https://github.com/sultan-language/supax), in the project's directory:

```sh
supax add redis
```

## Modules

| Module | Arabic name | Contents |
|---|---|---|
| `redis.connection` | `ريديس.اتصال` | Opening, configuring and closing a connection |
| `redis.command` | `ريديس.أوامر` | Sending commands and taking their replies |
| `redis.reply` | `ريديس.ردود` | Replies and their types |
| `redis.async` | `ريديس.غير_متزامن` | Connections with callbacks for an event loop |
| `redis.tls` | `ريديس.تي_إل_إس` | TLS on a connection |
| `redis.reader` | `ريديس.قراءة` | Reading replies from bytes |
| `redis.error` | `ريديس.أخطاء` | Results and kinds of errors |
| `redis.text` | `ريديس.نصوص` | The dynamic strings of the library |
| `redis.memory` | `ريديس.ذاكرة` | The memory functions the library uses |
| `redis.source` | `ريديس.مصدر` | The C files themselves; the other modules take their names from it |

## Notes

- Supported systems: Linux and macOS, on x86-64 and ARM64.
- Building needs the system's C headers: the `libc6-dev` package or its equivalent on Linux, the Xcode command line tools on macOS.
- The functions are the C functions themselves: they are called inside `unsafe` and follow the ownership and error rules of [hiredis's documentation](https://github.com/redis/hiredis).
- For TLS, `enable_tls` is called once, before the first secure context is made.
- Verifying the server always includes its name: it is taken from `verify_name`, or from `server_name` when that is missing, and a context with neither is refused. Client certificates are not supported.
- The TLS handshake waits until it is complete, on an asynchronous connection too.
- No names are given for functions that take a `va_list`, for functions defined inside headers, or for what is about OpenSSL.

## Dependencies

Installed automatically: [c_vectors](https://github.com/supax0/c_vectors) and [tls_ffi](https://github.com/supax0/tls_ffi)

## License

[MIT](../../LICENSE) for the package. hiredis is under the 3-clause BSD license; its text is in [src/hiredis/COPYING](../../src/hiredis/COPYING).
