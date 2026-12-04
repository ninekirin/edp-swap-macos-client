# EDP 加密 U 盘的 macOS 工具

`edp_read.py` 使用交换区口令，从这支 `SanDisk 3.2Gen1` 的原始扇区按需解密 NTFS 数据。它支持检查卷、列目录和导出单个文件。读取真盘需要在已能运行 `sudo dd` 的 macOS「终端」里执行。工具以只读方式打开设备，导出时由终端把标准输出重定向到本机文件。

## 在 Finder 挂载

完成下文的一次性依赖安装后，双击 `挂载交换区.command`。入口自动识别这支 U 盘，按提示输入 Mac 管理员密码和交换区口令后，会在 Finder 打开 `/Volumes/交换区`。在 Finder 里弹出卷，或在运行窗口按 Control-C 卸载。

在终端运行下面的命令，可在窗口打开期间监听插盘。每次检测到这支盘时都会弹出终端口令提示，并在验证成功后自动挂载。

```sh
./挂载交换区.command --watch
```

默认挂载使用 macOS 自带的 WebDAV 客户端和只监听 `127.0.0.1` 的临时文件服务。管理员进程负责创建挂载点并取得设备只读句柄，文件服务以普通用户身份从 NTFS 按需读取和解密，口令从终端读取。监听随终端会话结束。

## 用终端检查和导出

初次使用时，从仓库根目录执行以下安装命令。挂载和命令行读取共用这个虚拟环境。

```sh
cd outputs/sandisk-ntfs-macos
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

```sh
diskutil list external physical
sudo .venv/bin/python -I edp_read.py /dev/rdisk4 probe
sudo .venv/bin/python -I edp_read.py /dev/rdisk4 list /
```

重新插盘后核对 `diskutil` 的编号，再更新命令中的 `/dev/rdisk4`。每次运行都在终端的隐藏提示里输入交换区口令。列目录时可以用 `/文件夹` 查看下一级。

导出时替换示例中的两个文件名。`set -C` 防止覆盖同名文件。命令失败时输出文件可能只写入了一部分，以命令的退出状态为准。

```sh
(umask 077; set -C; sudo .venv/bin/python -I edp_read.py /dev/rdisk4 cat '/文件夹/文件名' > "$HOME/Downloads/文件名")
```

通过整盘开头捕获的镜像也可以用来验证口令和 NTFS 头。读取镜像无需 `sudo`，请将命令中的文件名换成自己的镜像。

```sh
.venv/bin/python -I edp_read.py /path/to/usb_head.bin probe
```

## 按需读写交换区

普通双击使用只读模式。运行 `--write` 时，NTFS-3G 通过本机套接字按需读取并解密 U 盘扇区。它仍由 macFUSE 挂载，Finder 通过本机 WebDAV 访问。磁盘上的 `volume.ref` 是稀疏占位文件，本机只保存修改块的密文、已读区间的校验值和提交时的回滚日志。修改文件大小会影响本机暂存占用。

首次使用按需读写，需要在工具目录编译桥接驱动。依赖为 Xcode Command Line Tools、`pkg-config` 和 macFUSE 的 FUSE 2 SDK。脚本从上游取得固定版本的 NTFS-3G，校验 SHA-256，再把生成的驱动安装到本目录的 `.ntfs-tools/bin/`。[NTFS-3G 发布说明](https://github.com/tuxera/ntfs-3g/releases/tag/2026.11.30)

在 Finder 编辑完后正常弹出 `/Volumes/交换区`，再在终端输入 `s` 将已暂存的变更加密写回。

```sh
./build-ntfs-bridge.sh
./挂载交换区.command --write
```

默认使用 macFUSE 的 FSKit 后端。已启用 macFUSE 内核后端的 Mac 可以用 `EDP_MACFUSE_BACKEND=kernel ./挂载交换区.command --write`。[macFUSE 后端说明](https://github.com/macfuse/macfuse/wiki/FUSE-Backends)

新增或覆盖单个文件时可直接使用 `--put`，目标父目录须已存在。装有桥接驱动时，这个命令也按需访问 NTFS。

```sh
./挂载交换区.command --put "$HOME/Downloads/要复制的文件" '/目标文件名'
```

直接回车保留已正常卸载的修改，输入 `d` 放弃这些修改。之后可以用 `--save` 提交保留的修改。

```sh
./挂载交换区.command --save
```

提交前会校验此前访问过的原盘区间。若原盘已被其他程序修改，提交会停止并保留暂存结果。写回只涉及交换区内有变化的块，先持久化原始和新密文的日志，刷盘后逐区间回读。挂载异常退出时，会把该次未正常卸载的修改隔离在本机，避免与之前已正常卸载的工作混用。暂存目录位于 `~/Library/Application Support/edp-exchange-write/`。

按需模式由 NTFS-3G 检查 NTFS 日志和休眠状态。若拒绝读写，请在 Windows 用原厂程序解锁交换区，检查对应的交换区盘符，再安全弹出。[Microsoft CHKDSK 文档](https://learn.microsoft.com/windows-server/administration/windows-commands/chkdsk)

### 旧镜像模式

`--write-image` 使用原有 APFS 工作镜像，首次运行需留出至少等于 NTFS 已分配空间的本机容量。可用 `--save-image` 提交旧镜像里保留的修改。未安装桥接驱动时，`--put` 继续使用 NTFS-3G 的 `ntfscp` 与旧镜像，带待检查标志的卷可通过按需模式使用。

## 盘上格式与解密顺序

| 项目 | 本盘实测 |
| --- | --- |
| 设备 | USB `0781:55a3`，`61,505,273,856` 字节，512 字节每扇区 |
| 启动分区 | MBR 类型 `0x0E`，从 LBA `63` 开始，共 `20,417` 扇区，FAT16 |
| Windows 工具 | `EdpEDisk.exe`，PE32 x86，版本 `8198.2114.617.119`，含 `EdpEDiskCtrl.dll` 和 Windows 磁盘驱动 |
| EDP 元数据 | LBA `4` 的滚动异或头解出 `LLGB`，LBA `11` 的 `DRKB` 解出 `PDKB`，LBA `12` 的分区表解出 `EDPF`，版本 `0x206` |
| 交换区 | LBA `20,480`，绝对字节偏移 `10,485,760`，长度 `58,406,862,848` 字节，NTFS |
| NTFS 几何 | 每簇 `4,096` 字节，`$MFTMirr` 在绝对 LBA `20,496`，`$MFT` 在绝对 LBA `6,311,936` |

1. 解开布局头后，以 `DRKB` 前半部、USB VID/PID 的小写十六进制文本、整盘字节数的小端编码计算设备标识校验值。将 4 字节 CRC 按小端编码重复四次，再与 16 字节 ASCII 常量 `EDPSECDISK200709` 异或并扩展为 AES-128 轮密钥。每个 16 字节元数据块的缓冲区内偏移按 64 位小端编码，循环异或到轮密钥。设备标识解出后，以其小写字节串的 CRC 解开 `EDPF` 分区表。
2. 选择类型 `2` 的记录。口令按 GBK 编码，先验证 EDP CRC32，再用 MD5 的 16 字节摘要作为 SM4 密钥，解出记录中封装的交换区数据密钥。数据密钥还要通过独立的 EDP CRC32 校验。EDP CRC32 的反射多项式为 `0xEDB88320`，初始值为 0，计算结束直接返回。
3. 用数据密钥按 SM4-ECB 解密交换区，得到 NTFS。读取器以文件系统的字节范围按需解密，不必复制整个 58.4 GB 交换区。

## 实测依据

已知正确口令通过了口令和数据密钥校验，修改字母大小写后的口令在第一步被拒绝。解出的引导扇区包含 `NTFS` 和 `55 AA` 签名。由补读的密文得到的 `$MFT` 首四条记录通过 NTFS 扇区校验，与 `$MFTMirr` 对应记录逐字节一致。第 5 号文件记录确认为 NTFS 的根目录。

使用原始扇区镜像和补读密文验证了真实子目录的枚举与单个普通文件的完整导出。macOS 通过系统 WebDAV 挂载了由密文样本构建的测试卷，读出的文件与直接解密逐字节一致。分段读取、中文路径、只读限制和重新插入触发均通过测试。真盘设备节点到 Finder 的完整流程有待验证。

公开项目展示了同系列 EDP 的元数据和驱动分析。本盘的设备身份、加密模式及 NTFS 类型以实测为准。[EDP 技术资料](https://github.com/daydream-wjh/edp-swap-macos-client/tree/7acd7f56e15776f00917093be485e68e47174db1/docs/reports)

按需写入在 macFUSE 内核后端、macOS WebDAV 和独立 NTFS 测试镜像上验证了新建、重命名、删除、加密写回和读回。可通过 `.venv/bin/python -m unittest test_overlay` 复测原盘冲突、暂存恢复、回滚和交换区边界保护。
