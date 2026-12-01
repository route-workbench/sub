# 订阅转换面板

[打开面板](https://route-workbench.github.io/sub/)

Flutter Web 在浏览器内生成并下载 `mihomo.yaml` 和 `sing-box.json`。网页跟随系统明暗主题，使用新闻简报同款青柠绿。无需登录或运行 Codespaces。

- 支持粘贴 HTTPS 订阅链接、选择原订阅文件、粘贴订阅内容和补充手动节点。链接读取须经订阅商的跨站访问许可，失败时可以直接导入文件。
- 部分订阅商向浏览器返回占位记录。Windows 用户可在面板下载兼容组件并解压，双击 `Start-Compatibility.cmd`，再从本机连接页点「打开订阅转换面板」。在打开的 GitHub 面板中粘贴原链接并生成。组件需要 Node.js 22 或以上版本，只监听本机，从订阅商读取原始响应。请保留本机连接页和组件窗口。
- YAML、JSON、Base64 和常见节点链接使用同一个转换器。转换和下载均在本机浏览器处理，订阅内容不提交仓库或转换服务器。
- 导入时会过滤已知指向本机的 Shadowsocks 订阅占位节点。只有占位节点，或配置仅引用节点提供器时，请导入本身包含节点的配置。
- 默认沿用原订阅中主代理和测速组的名称。只含节点的订阅可使用「My Proxy」和「Auto Select」。多份订阅优先选用第一份包含可用节点和组名的订阅。
- Trading212、Spotify、AI、Telegram 和 Financial 的手选组均可跟随主代理。没有合格节点的测速组会省略，对应的手选组默认拒绝连接，仍可手动选择主代理。
- 主代理组默认选择自动组。Mihomo 通过主代理下载文本规则集。sing-box 1.14 及以上通过独立 HTTP 客户端直连下载压缩的 SRS 规则集，启动时无需先连通主代理。
- sing-box 将相邻且去向相同的域名或 IP 条目合并，分流优先级保持一致。
- Copilot 走 AI Select，Bing 走主代理组。原分流规则保留相对顺序，上游订阅只提供节点。

## 构建

需要 Node.js 22、pnpm、Flutter 3.50.1 和 sing-box 1.14.6。将 `sing-box` 放在 PATH 中，或用 `SING_BOX_BIN` 指定其路径。打包 Windows 兼容组件时使用 Windows 的 `tar.exe` 或其他系统的 `zip`。以下命令在 Bash 中执行。

```sh
pnpm install --frozen-lockfile
pnpm build:core
pnpm test
flutter precache --web
FONT_SUBSET_BIN=/path/to/flutter/bin/cache/artifacts/engine/linux-x64/font-subset bash scripts/web-assets.sh
cd app
flutter pub get
flutter build web --release --base-href /sub/ --pwa-strategy=none --no-web-resources-cdn
```

GitHub Actions 将 `app/build/web` 发布到 GitHub Pages。构建时按固定提交与 SHA-256 下载公开规则快照，再生成同源的文本和 SRS 文件。原数据来源与许可证见 `rules/provider-meta.json` 和 `licenses/`。字体许可证见 `app/assets/OFL.txt`。
