# keyvault

[English](README.md)

keyvault 把 AWS 访问密钥存进系统密钥环，避免写入 `~/.aws/credentials` 这类明文文件。macOS 版还支持其他密钥和 SSH。Ubuntu 版（包括 Amazon WorkSpaces 的 Ubuntu 桌面）通过桌面密钥环提供 `keyvault aws` 命令。

## Ubuntu

在 Ubuntu 桌面会话里打开终端。keyvault 使用当前用户的 D-Bus Secret Service 和默认密钥环，通常由 GNOME Keyring 提供。AWS CLI 取凭证时，密钥环需要可访问且已解锁。

### Homebrew

```bash
brew install will-sa/tap/keyvault
keyvault aws set work
keyvault aws doctor work
```

Homebrew 会安装匹配架构的预编译 Linux 版和提供 `secret-tool` 的 `libsecret` 依赖。

### 手动安装

从 [GitHub Releases](https://github.com/will-sa/keyvault/releases) 下载并解压对应的安装包。用 `uname -m` 看架构，`x86_64` 选 `linux-amd64`，`aarch64` 选 `linux-arm64`。在解压出的 `keyvault` 所在目录执行以下命令。也可以在仓库里用 Go 1.26.2+ 运行 `make install` 从源码安装。

```bash
sudo apt install libsecret-tools
install -Dm755 ./keyvault "$HOME/.local/bin/keyvault"
export PATH="$HOME/.local/bin:$PATH"
keyvault aws set work                     # 在终端按提示输入访问密钥
aws sts get-caller-identity --profile work
```

如果 `~/.aws/credentials` 里已有长期访问密钥，可以用 `keyvault aws import work` 迁移。两个命令都会为该 profile 配置 `credential_process`。在 Amazon WorkSpaces 上，用登录桌面的账号运行这些命令。SSH 或其他无桌面会话需要能访问该账号的 Secret Service，且密钥环已解锁。

用 `keyvault aws doctor work` 检查 `secret-tool`、密钥环条目和 `credential_process` 配置。命令只输出诊断状态，任一检查失败时返回非零退出码。要向 AWS 验证凭证，请运行 `aws sts get-caller-identity --profile work`。

## macOS

- **自动上锁**：空闲 15 分钟或 Mac 睡眠时，钥匙串自动上锁。
- **只信任 keyvault**：其他程序（包括 `/usr/bin/security`）读取时，系统都会弹窗询问。
- **指纹解锁**：可以用 Touch ID 或 Apple Watch 代替输入钥匙串密码；多个请求同时到达时只问一次。
- **AWS 无缝替换**：AWS CLI 和各种 SDK 通过 `credential_process` 取密钥，profile 名字、脚本和工具都不用改。
- **任意密钥**：数据库密码、API token 等，用 `keyvault get/set` 存取。

## 工作原理

```
aws / SDK ──credential_process──▶ keyvault aws credential prod ──▶ keyvault.keychain（已上锁？）
                                                                      │
                                                     Touch ID ──▶ 用登录钥匙串里保存的密码解锁
```

- 密钥存在 `~/Library/Keychains/keyvault.keychain-db`，放在一个条目里，这个条目只信任 keyvault。
- 启用指纹解锁后，这个钥匙串的密码保存在登录钥匙串里，同样只信任 keyvault；只有 Touch ID 通过后，keyvault 才会去读它。

## 能防住什么，防不住什么

**能防住：**
- 明文密钥通过文件分享、同步、备份或复制主目录泄露出去；
- 其他程序直接读取钥匙串；
- 钥匙串上锁期间，别人动你的电脑。

**防不住：**
- 钥匙串解锁期间，以你的身份运行的程序（它可以执行 `keyvault get`）；
- 账号本身被入侵。

所以无论如何，密钥都应该只给最小的权限。

## 环境要求

- macOS（Apple 芯片或 Intel）。指纹解锁需要 Touch ID 或 Apple Watch。
- 编译需要 Go 1.26+ 和 Xcode 命令行工具（`xcode-select --install`）。keyvault 通过 cgo 调用系统的 Security 和 LocalAuthentication 框架。

## 安装

### Homebrew（推荐）

```bash
brew install will-sa/tap/keyvault
brew upgrade keyvault        # 以后更新
```

Homebrew 安装的是预先编译好的通用版程序（同时支持 Apple 芯片和 Intel），并用项目证书签了名。你的钥匙串按这张证书识别 keyvault，所以 `brew upgrade` 之后，新版本只需要用钥匙串密码批准一次。下次在终端里运行时，keyvault 会自己问你，见[更新 keyvault](#更新-keyvault)。

`brew install --HEAD will-sa/tap/keyvault` 则会从最新源码编译。源码编译的版本没有签名，每次升级后 macOS 会弹窗问一次，选 **始终允许** 即可。

### 从源码安装

1. **建一张代码签名证书**（只做一次，推荐）。打开“钥匙串访问”，选菜单 **钥匙串访问 → 证书助理 → 创建证书…**，按下面填写：
   - 名称：`keyvault`
   - 身份类型：**自签名根证书**
   - 证书类型：**代码签名**
2. **编译并安装**（会建链接 `~/.local/bin/keyvault`，请把 `~/.local/bin` 加进 `PATH`）：

   ```bash
   make install SIGN_ID=keyvault
   ```

   第一次签名时，系统会问 codesign 能否使用证书的私钥，选 **始终允许**。

## 快速开始

```bash
keyvault setup                       # 创建钥匙串，设一个和 Mac 登录密码【不同】的密码
keyvault touchid enable              # 输一次上面的密码，再按一下指纹
keyvault aws import --all --dry-run  # 先预览哪些会被搬走
keyvault aws import --all            # 把 ~/.aws/credentials 搬进钥匙串
aws sts get-caller-identity --profile prod   # 和以前一样能用
```

钥匙串密码一定要和 Mac 登录密码不同。两者相同时，只要登录钥匙串是解锁的，macOS 就会悄悄替它解锁，自动上锁形同虚设。

## AWS

| 命令 | 作用 |
|---|---|
| `keyvault aws import [profile...] \| --all [--dry-run]` | 把明文密钥搬进钥匙串。每个 profile 先通过钥匙串登录验证，成功后才删明文；失败会撤销 |
| `keyvault aws set <profile> [--stdin]` | 存一把新密钥：手动输入，或从标准输入传 JSON `{"AccessKeyId":"…","SecretAccessKey":"…"}`。默认先用 STS 验证，加 `--no-verify` 跳过 |
| `keyvault aws list` | 列出用 keyvault 的 profile，以及还是明文的 profile |
| `keyvault aws get <profile>` | 以 JSON 输出密钥，给其他程序用 |
| `keyvault aws restore <profile>` | 把密钥写回 `~/.aws/credentials`（撤销） |
| `keyvault aws remove <profile>` | 删除密钥和对应的 `credential_process` 行 |

导入后，`~/.aws/config` 里的 profile 是这样的：

```ini
[profile prod]
region = us-east-1
credential_process = /Users/you/.local/bin/keyvault aws credential prod
```

## 其他密钥

```bash
keyvault set myapp/db-password                 # 输入时不回显
printf '%s' "$TOKEN" | keyvault set ci/token   # 也可以从标准输入读
keyvault get myapp/db-password
keyvault list                                  # 只列名称，不显示值
keyvault delete ci/token
```

其他程序可以直接调用 `keyvault get <名称>`。退出码：
- `0`：成功
- `2`：没有这个密钥
- `3`：钥匙串还没创建
- `1`：其他错误

以 `aws/` 开头的名称留给 `aws` 系列命令使用。

## 更新 keyvault

macOS 按程序的代码指纹（cdhash）记录哪些版本可以读钥匙串条目，每次编译出的新版本指纹都不同。更新后，用钥匙串密码批准一次新版本：

```bash
keyvault approve
```

在终端里运行时，keyvault 发现自己还没被批准，会直接问密码并自动批准。被 AWS CLI 等程序在后台调用时，macOS 会弹一次窗，选 **始终允许** 即可。

没有签名证书时，钥匙串只按每个版本的指纹识别程序。重新编译后，光批准还不够，macOS 还会再问一次，所以请给程序签名。

注意：`security set-generic-password-partition-list` 对这个钥匙串不起作用。它不在钥匙串搜索列表里，那个命令会把密码用到登录钥匙串上。请用 `keyvault approve`。

## 状态和常见问题

```bash
keyvault status          # 是否上锁、是否启用指纹、当前版本是否已批准（不会弹窗）
keyvault status --json
```

- **每次读取都弹窗要密码**：当前版本还没批准，运行 `keyvault approve`。
- **钥匙串好像从来不上锁**：它的密码和登录密码相同。先改密码：

  ```bash
  security set-keychain-password ~/Library/Keychains/keyvault.keychain-db
  ```

  再重新运行一次 `keyvault touchid enable`。
- **无人值守的定时任务**（cron、launchd）：钥匙串上锁时读不到密钥，因为没人按指纹。

## 卸载

先用 `keyvault aws restore <profile>`（或 `aws configure`）把每个 profile 恢复成明文，然后：

```bash
keyvault touchid disable
security delete-keychain ~/Library/Keychains/keyvault.keychain-db
rm ~/.local/bin/keyvault      # 或：brew uninstall keyvault
```

## 发布新版本（维护者）

打一个版本标签并推送，剩下的由[发布流程](.github/workflows/release.yml)自动完成：
- 跑测试；
- 编译并签名通用版程序（`make dist`）；
- 发布 GitHub release；
- 用[模板](packaging/homebrew/keyvault.rb.tmpl)更新 `will-sa/homebrew-tap` 里的 `Formula/keyvault.rb`。

```bash
git tag v0.2.0 && git push origin v0.2.0
```

发布流程需要把签名证书存成 GitHub secret（说明见流程文件里的注释）。**发布时请一直用同一张证书。** 用户的钥匙串按这张证书识别 keyvault，换了证书，每个用户都得在 macOS 弹窗里重新确认一次。

## 开发

```bash
make test   # 测试使用临时钥匙串，不会碰你的钥匙串
make hooks  # 每个克隆做一次：每次提交前检查有没有隐私信息
```

`scripts/check-private.sh` 会拦下这些内容：邮箱、AWS 访问密钥和账号 ID、私钥、真实的用户目录，以及不是 GitHub noreply 邮箱的提交作者。CI 在每次推送时也会检查。你自己的敏感词（公司名、其他账号名等）写进 `.git/info/private-words`，一行一个。这个文件 git 永远不会提交或推送。

## 许可证

[Apache License 2.0](LICENSE)
