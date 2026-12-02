# QQ 聊天记录导出工具

把电脑版 QQ（NTQQ）的聊天记录导出成一个**单文件 HTML 网页**。网页里和 QQ 一样有会话列表、聊天气泡，可以看图片、听语音、看合并转发，还能按会话/时间筛选、逐条节选，再导出成新的 HTML 发给别人。

**全程在本机完成：不联网、不上传、不收集任何信息。**

## 功能

- 自动从运行中的 QQ 进程内存提取数据库密钥（不写入文件、不上传）
- 自动定位本机 `Tencent Files\<QQ号>\nt_qq` 数据目录，支持多账号选择
- 解密并解析全部会话：文字、图片、语音（转 MP3）、表情、文件、卡片、回复、系统提示
- 完整展开合并转发（含套娃转发、转发内嵌图片/语音/表情，内联到原对话位置）
- 生成同款 HTML：会话勾选、群聊/私聊筛选、起止日期、逐条节选、批量节选、从起点节选、再次导出
- 导出范围可选：全部会话 / 指定会话 / 只群聊 / 只私聊
- 媒体模式可选：完整（内嵌图片语音表情） / 纯文字（快、文件小）

## 下载

直接下载 [QQ-Chat-HTML-Exporter.exe（约 25MB）](https://github.com/gwxxwg12332/qq-chat-html-exporter/releases/download/v1.0.0/QQ-Chat-HTML-Exporter.exe)，无需安装；也可到 [Releases](../../releases) 页面查看。

> 杀毒软件偶尔会误报（程序需要读取 QQ 进程内存来提取密钥，行为类似内存扫描工具）。这是正常现象，本工具不联网、不上传、不收集信息，源码完全公开可自行编译。

## 使用方法

1. 登录电脑版 QQ，并保持 QQ 开着。
   想导出更早的记录，先在 QQ 里把需要的会话**往上翻到底**，让 QQ 把云端旧消息加载到本机，再运行本工具。
2. 右键 `QQ聊天记录导出工具.exe` → **以管理员身份运行**（弹 Windows 提示点「是」）。
   多数情况下不提权也能用；若提示密钥提取失败，务必用管理员身份重试。
3. 按窗口提示操作：选账号 → 回车确认已加载历史 → 选 `F`（完整）/`T`（纯文字）→ 选导出范围。
4. 完成后自动打开生成的 HTML，文件就在 exe 同一目录。

导出的 HTML 用任意现代浏览器（Edge / Chrome / QQ 浏览器）双击即可打开，对方无需安装任何东西。

## 从源码编译

需要 Windows + Python 3.14（理论上 3.10+ 也可）。

```bat
pip install numpy pycryptodome sqlcipher3 pyinstaller
cd src
pyinstaller --onefile --noconfirm --clean --name "QQ聊天记录导出工具" ^
  --add-binary "tools/silk_v3_decoder.exe;tools" ^
  --add-binary "tools/lame.exe;tools" ^
  --hidden-import numpy --hidden-import sqlcipher3 qq_export.py
```

产物在 `src/dist/`。`tools/` 里是语音转码用的 `silk_v3_decoder.exe` 和 `lame.exe`（用 lame 代替体积庞大的 ffmpeg，单文件 exe 才能压到 25MB）。

也可以不编译，直接 `python qq_export.py` 运行源码版。

## 原理简述

新版 QQ（NTQQ）用 SQLCipher 加密本地数据库，16 位随机口令以明文形式存放在 QQ 主进程堆内存中。工具从内存里枚举符合口令特征的候选串，用目标数据库做真实解密校验来找出正确口令，然后 `sqlcipher_export` 导出明文库，解析 `40800` protobuf 消息体，最后渲染成 HTML。

媒体还原：图片按 protobuf 里的 md5 在 `nt_data` 全目录索引匹配；语音 `.amr` 实为 SILK_V3，用 `silk_v3_decoder.exe` 解码为 PCM，再用 lame 以 24kHz 单声道编码为 MP3（采样率必须 24000Hz，否则语速变慢）。

## 常见问题

- **没有检测到正在运行的 QQ**：先启动并登录电脑版 QQ，保持开着。
- **密钥提取失败**：右键程序 → 以管理员身份运行；确认 QQ 已登录。
- **没有找到 QQ 数据目录**：工具读取 `文档\Tencent Files\<QQ号>\nt_qq`。若改过数据目录，请放回默认位置或登录一次 QQ。
- **HTML 很大**：完整模式把图片语音表情内嵌进网页。选 `T` 纯文字，或在网页里勾选需要的会话再「导出勾选内容」。
- **更早的记录**：QQ 撤回/未落库的云端消息无法直接读取，需在 QQ 里上翻触发落库。
- **撤回的消息**：无法恢复。撤回后本地数据库没有残留原文，任何工具都恢复不了。

## 隐私与免责

- 仅用于导出**你自己**本机已登录 QQ 的聊天记录，请遵守相关法律法规，勿用于侵犯他人隐私。
- 密钥仅在本机内存中临时提取，用完即弃；不联网、不上传、不写入文件。
- 本项目与腾讯无关。

## 支持作者

如果这个工具帮到了你，欢迎请作者喝杯咖啡：

<a href="https://afdian.com/a/wagesperks"><img src="https://img.shields.io/badge/爱发电-支持作者-ff6699" alt="爱发电 · wagesperks"></a>

或访问 https://afdian.com/a/wagesperks

## 许可

MIT
