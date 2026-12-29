# Clash / Mihomo 与 AdGuard 规则

[![自动更新](https://github.com/rayfalling/ios_rule_script/actions/workflows/update.yml/badge.svg)](https://github.com/rayfalling/ios_rule_script/actions/workflows/update.yml)

本项目基于 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script/tree/0b6897dc17e0c513d25449c935a9694818e32f0c)。保留原作者声明及第三方来源。许可证见 [LICENSE](LICENSE)。

- [Clash / Mihomo](rule/Clash) 包含 542 个分类。订阅完整规则时优先使用名称带 `_Classical.yaml` 的文件。没有该文件时使用同名 YAML。两者均使用 `behavior: classical`。
- [AdGuard](rule/AdGuard) 从 5 个同名 Clash 组导出域名规则。每个域名按后缀匹配，覆盖范围可能比 Clash 的 DOMAIN 更广。
- [复写](rewrite) 保留五个平台的历史文件及所需脚本。分流更新不执行复写或脚本。使用前请自行核查 MITM、Cookie 和第三方脚本依赖。

## AI 独立规则

[Claude](rule/Clash/Claude) · [Anthropic](rule/Clash/Anthropic) · [Copilot](rule/Clash/Copilot) · [Gemini](rule/Clash/Gemini) · [OpenRouter](rule/Clash/OpenRouter) · [Groq](rule/Clash/Groq) 的输入由 [source/rule/AI](source/rule/AI) 直接维护。前四组保留了原有公开提交中的规则，后两组各匹配一个主域名及其子域名。[OpenAI](rule/Clash/OpenAI) 和 [TencentVideo](rule/Clash/TencentVideo) 分别合并远程规则及 [OpenAI 补充源](source/rule/AI/OpenAI.list)、[腾讯视频补充源](source/rule/TencentVideo/TencentVideo.list)。

专用规则通常需要先于通用代理、Google、Microsoft 等大型规则。部分 AI 规则包含通用的支付、身份验证和 CDN 域名，请检查策略顺序。

## 维护

[更新工作流](.github/workflows/update.yml) 每天北京时间 04:00 触发，也可以手动运行。[规则清单](config/rules.json) 记录输入、包含关系、排除项和输出路径。生成器按依赖顺序从当前输入完整重建，不把旧成品合入新规则。无直接来源的三个派生分类由 ChinaMax 或 China 过滤生成。

[下载器](generator/fetch.py) 只读取指定文本，不执行上游程序。[解析器](generator/parse.py) 支持常用域名、地址段、进程名与部分过滤语法。未知格式不会转换。远程来源下载失败、返回错误页或没有可解析规则时，只对该 URL 使用上次验证通过的缓存，运行摘要列出这些来源。没有有效缓存、缺少本地源、输出为空或变化异常时，本轮停止发布。只有校验通过的变更才由 Actions 提交。部分历史分类已因没有可用输入移除，请以索引为准。

缓存按完整 URL 分开保存在 .source-cache/v1。首次联网生成成功后才会有缓存。Actions 在作业成功后保存缓存，若缓存已被清理则需要重新获取对应来源。本地维护的规则始终从工作区读取。

使用 Python 3.11+ 和 curl，在仓库根目录运行以下命令。

```sh
python -m unittest discover -s tests -v
python -m generator.build --check
python -m generator.build --report preview.md
python -m generator.build --apply
```

前两条进行离线测试和文件检查，第三条联网预览，最后一条生成文件。离线回放与预览不会覆盖有效缓存。

## 原项目声明与致谢

## 特别声明

1. 本项目内所有资源文件，禁止任何公众号、自媒体进行任何形式的转载、发布。
2. 编写本项目主要目的为学习和研究ES6，无法保证项目内容的合法性、准确性、完整性和有效性。
3. 本项目涉及的数据由使用的个人或组织自行填写，本项目不对数据内容负责，包括但不限于数据的真实性、准确性、合法性。使用本项目所造成的一切后果，与本项目的所有贡献者无关，由使用的个人或组织完全承担。
4. 本项目中涉及的第三方硬件、软件等，与本项目没有任何直接或间接的关系。本项目仅对部署和使用过程进行客观描述，不代表支持使用任何第三方硬件、软件。使用任何第三方硬件、软件，所造成的一切后果由使用的个人或组织承担，与本项目无关。
5. 本项目中所有内容只供学习和研究使用，不得将本项目中任何内容用于违反国家/地区/组织等的法律法规或相关规定的其他用途。
6. 所有基于本项目源代码，进行的任何修改，为其他个人或组织的自发行为，与本项目没有任何直接或间接的关系，所造成的一切后果亦与本项目无关。
7. 所有直接或间接使用本项目的个人和组织，应24小时内完成学习和研究，并及时删除本项目中的所有内容。如对本项目的功能有需求，应自行开发相关功能。
8. 本项目保留随时对免责声明进行补充或更改的权利，直接或间接使用本项目内容的个人或组织，视为接受本项目的特别声明。

# 感谢

以下排名不分先后

[@BaileyZyp](https://github.com/BaileyZyp)   [@Mazeorz](https://github.com/Mazeorz)   [@LuzMasonj](https://github.com/LuzMasonj)  [@chouchoui](https://github.com/chouchoui)  [@ypannnn](https://github.com/ypannnn)  [@echizenryoma](https://github.com/echizenryoma)  [@zirawell](https://github.com/zirawell)  [@urzz](https://github.com/urzz)  [@ASD-max](https://github.com/ASD-max)

