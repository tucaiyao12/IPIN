# IPIN macOS 封装

zig 交叉编译（`build.sh`），与 Linux 同一份 `../linux/ipin.c` + core：
- `ipin-aarch64-macos-s`：Mach-O 64-bit arm64，148,752 字节
- `ipin-x86_64-macos-s`：Mach-O 64-bit x86_64，121,879 字节

2026-12-25 本机 file 命令验格式通过。无 Mac 真机，运行未验证
（首次运行可能被 Gatekeeper 拦，需右键打开或 xattr 去隔离，未验证）。
为 macOS 编译在 ipin.c 顶部加了 `_DARWIN_C_SOURCE`（暴露 struct ip_mreq）。
