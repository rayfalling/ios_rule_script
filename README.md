# Clash / Mihomo 与 AdGuard 规则

[![更新状态](https://github.com/rayfalling/ios_rule_script/actions/workflows/update.yml/badge.svg)](https://github.com/rayfalling/ios_rule_script/actions/workflows/update.yml)

本仓库从 [blackmatrix7/ios_rule_script 的归档提交](https://github.com/blackmatrix7/ios_rule_script/tree/0b6897dc17e0c513d25449c935a9694818e32f0c) 派生，保留原作者和第三方来源说明。[GPL-2.0](LICENSE)。本分支只发布 `master`。

| 内容 | 维护范围 |
| --- | --- |
| [Clash / Mihomo](rule/Clash) | 691 组，含 689 组原分类及独立维护的 [OpenRouter](rule/Clash/OpenRouter) 和 [Groq](rule/Clash/Groq)。原路径保留，分组页面列出实际存在的文件 |
| [AdGuard](rule/AdGuard) | 6 份列表，从对应 Clash 组的 DOMAIN 和 DOMAIN-SUFFIX 导出 |
| [复写](rewrite) | Loon、Quantumult X、Shadowrocket、Stash 和 Surge 的历史版本。保留源文件和 7 个被引用的 JS，不自动执行或更新外部脚本 |

原先使用 raw.githubusercontent.com 的 master 订阅可将仓库名换成 `rayfalling/ios_rule_script`。请保留原有文件名和 behavior。部分大型规则的普通 YAML 只包含拆分后的剩余规则，单独订阅时请按分组说明选择完整的 Classical 文件。

- [Clash OpenAI 示例](https://raw.githubusercontent.com/rayfalling/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml)
- [AdGuard AdvertisingLite 示例](https://raw.githubusercontent.com/rayfalling/ios_rule_script/master/rule/AdGuard/AdvertisingLite/AdvertisingLite.txt)

复写中的旧链接已指向本仓库。五个被引用的脚本已被原作者移入 `script/archive/`，功能和服务兼容性未验证。部分复写涉及 MITM、Cookie 和外部代码，使用前请审查。分流规则无需开启复写。

## 自动更新

[Refresh rules](https://github.com/rayfalling/ios_rule_script/actions/workflows/update.yml) 每天北京时间 04:00 触发，也可以选择 Run workflow。运行摘要列出各组增减、保留原因和不可用来源。抓取失败、校验失败或没有差异时不会发布无效版本。推送只涉及分流规则、分组说明和增量记录。

1. [历史提取器](generator/history.py) 读取归档版本和 6 个历史提交。分类、1,068 个去重来源、子规则、排除项和输出变体见 [rules.json](config/rules.json)。[history.json](config/history.json) 保存旧来源及最后出现的采样提交，旧链接只作考证。
2. [下载器](generator/fetch.py) 按仓库批量下载，只读取指定文本。原项目的本地输入直接取自 [source/rule](source/rule)。[解析器](generator/parse.py) 处理常用分流语法、域名、地址段和部分过滤器语法。忽略未知格式，禁止执行远端内容。
3. [生成器](generator/build.py) 以每组归档 `.list` 为固定基线，只维护其后的增量。首次接入远端数据需要与原组至少有一条相同规则。子组增量按依赖顺序传播，去重并应用排除关系。自动新增仅限域名和 CIDR。原有关键字、进程和 ASN 规则保留。
4. [增量记录](config/managed.json) 记录基线长度、使用过的源和校验值。曾参与更新的源失效时保留该组。上游撤回的增量可以移除，原始条目不会自动删除。添加超过 10%（至少 5 条）时先筛选多来源佐证，仍超限或删除超过 5%（至少 2 条）时保留上次结果。全局可解析源不足 60% 时终止发布。
5. [输出与校验](generator/render.py) 从同一组数据导出全部已有变体，检查拆分格式、no-resolve、IPv6 过滤和 AdGuard 的对应关系。复写只校验本仓库资源的引用。

## 已知限制

- 这是按历史证据重建的增量生成器。原作者的私有处理逻辑无法完整复现。原有 74 组没有直接来源。历史快照中有 57 组曾列出旧链接，未自动重新启用。其他失效源或无法验证的变动也会保留原规则。
- 原有的 DNS 存活筛选改用多来源交叉验证。未找到独立的 ChinaASN、MOOMusic 子组，其历史贡献保留在原始父组中。
- `ProxyLite_Domain.txt` 是 2022 年遗留的独立版本，保留 24,559 条原记录。当前 ProxyLite 请使用 [ProxyLite.yaml](rule/Clash/ProxyLite/ProxyLite.yaml)。
- 更新完成并不代表所有分类都有实时来源。请查阅每次运行摘要中的 snapshot、unavailable、missing previous source 和 change limit。

## 本地验证

在仓库根目录使用 Python 3.11+、Git 和 curl。生成器使用 Python 标准库。

```sh
python -m unittest discover -s tests -v
python -m generator.build --check
python -m generator.build --report preview.md
python -m generator.build --apply
```

前两条离线校验，第三条联网预览，第四条写入当前工作区。需要重新提取规则元数据时，先确保 [history.json](config/history.json) 中列出的 Git 对象在本地可用，再运行 `python -m generator.history`。这会重建规则及历史清单。日常更新不需要下载上游 Git 历史。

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

