# DocXRay — File Hidden Privacy X-Ray & Lossless Metadata Scrubber

> **在线零上传透视与一键净身台**：[https://xiaofuqi.me/xray/](https://xiaofuqi.me/xray/)  
> **Zero-upload web workbench**: [https://xiaofuqi.me/xray/](https://xiaofuqi.me/xray/)

大多数人以为在 Word 里“关掉修订模式”、在微信发图时“不勾原图”或导出 `.har` 抓包前随便删两行就安全了，但文件底层仍保留着大量肉眼看不见的隐私指纹。

Most people assume hiding Word comments or renaming a file removes sensitive traces. In reality, binary containers keep extensive hidden metadata inside XML parts, image marker segments, and JSON request logs.

---

## 7 类高频隐形泄密雷区 / 7 Common Hidden Privacy Leaks

1. **创建作者与最后修改人 (`docProps/core.xml`)**：`dc:creator` 与 `cp:lastModifiedBy` 常直接暴露员工工号、实名、前东家账号或外包猎头姓名。
2. **所属单位与引用模板 (`docProps/app.xml`)**：`Company`、`Manager`、`Template`（非 `Normal.dotm` 的内部报价母版名）与 `TotalTime`（例如仅编辑 6 分钟的赶工标书）极易引发招投标暗标废标或围标误判。
3. **自定义属性与内网水印 XML (`docProps/custom.xml` / `customXml/*`)**：第三方 OA、ERP 或内网插件写入的溯源标签和主机名指纹。
4. **未接受的修订删除底稿 (`<w:del>` / `<w:delText>`)**：只把视图切换为“无标记”并不会删除文本；底价、毛利率与内部争论依然以明文留在 `word/document.xml`。
5. **隐藏文字与残留批注 (`<w:vanish/>` / `word/comments.xml`)**：隐藏溯源编号、极浅白字以及包含内部评语的批注 XML。
6. **JPEG EXIF/GPS 与 PNG AI Prompt**：手机原图 `APP1 (0xFFE1)` 中隐藏机型与 `GPSInfo` 指针，Stable Diffusion / ComfyUI 导出的 PNG `tEXt` / `iTXt` / `zTXt` 块明文记录完整 Prompt 参数。
7. **HAR 抓包凭据泄露 (`.har`)**：向同事或外部支持发送排查抓包时，顺带泄露 `Cookie`、`Set-Cookie`、`Authorization: Bearer ...`、`X-Api-Key`、URL 查询参数密钥及 `postData` / `response.content` JWT。

> **关于 PDF 的边界说明**：PDF 依赖增量 `xref` 交叉引用字节偏移与电子签章 `/ByteRange`。DocXRay 在线工具对 PDF 采用**只读元数据透视**策略（解析 `/Info` 与 UTF-16BE 及 XMP），不强行改写二进制字节，避免损坏签章或导致文件无法打开；建议回源清理 `.docx` 后重新导出 PDF。

---

## 本仓附带：零依赖 Node.js 22+ 命令行扫描脚本

`docx-xray-cli.mjs` 为纯只读扫描脚本，无第三方 npm 依赖，使用 Node.js 22 内置 `zlib` 快速巡检本地文件：

```bash
# 运行内置自检
node docx-xray-cli.mjs --self-test

# 扫描本地 .docx / .xlsx / .pptx / .jpg / .png / .har
node docx-xray-cli.mjs ./bid-draft.docx
node docx-xray-cli.mjs ./capture.har
```

需要可视化查看明文预览、一键无损净身（保留 JPEG `SOS` 压缩流与 PNG `IHDR`/`IDAT`/`IEND` CRC）并在本地二次复检风险归零？请直接使用浏览器端零上传工作台（响应头强制 `CSP connect-src 'none'`）：

👉 **[https://xiaofuqi.me/xray/](https://xiaofuqi.me/xray/)**

---

## XiaoFuQi 本地优先隐私工具矩阵 / Related Tools

| 工具 | 定位 | 入口 |
| :--- | :--- | :--- |
| **DocXRay** | 文件底层隐形属性、修订底稿、EXIF/GPS、AI Prompt 与 `.har` 凭据透视净身（免费在线） | [xiaofuqi.me/xray/](https://xiaofuqi.me/xray/) |
| **SafeMask Pro · 零信盾** | **正文可见文字**本地脱敏与 AI 回复容错还原（给 DeepSeek/ChatGPT 审合同与财报前使用） | [xiaofuqi.me/safemask/](https://xiaofuqi.me/safemask/) |
| **PixelQuota Pro · 限流盾** | 二分法精准卡 20KB/30KB 报名照与 45° 斜纹身份证防盗水印 | [xiaofuqi.me/pixel/](https://xiaofuqi.me/pixel/) |
| **离线买断直购与双软件合集** | 单文件离线 HTML + 浏览器插件买断交付，无月费订阅 | [xiaofuqi.me/buy/](https://xiaofuqi.me/buy/) |

## License

MIT License — see [LICENSE](./LICENSE). 本开源仓库仅包含只读 CLI 扫描脚本与说明文档，不包含任何付费离线交付包。
