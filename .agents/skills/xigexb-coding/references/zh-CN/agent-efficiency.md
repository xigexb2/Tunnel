# Agent 上下文、Token 用量与文档提取

[English](../agent-efficiency.md) | **简体中文** | [规范索引](translations.md)

减少重复上下文和多余实现，保留任务的验收条件与可核查证据。先定位开销来自哪个环节。

## AE01 选择满足需求的最小实现

- 核对每项新增行为对应的需求。先查现有代码与契约，再评估标准库、平台原生能力和项目已有依赖。现有能力确实有缺口时，再增加代码或依赖。
- 按支持的输入、兼容性、无障碍、校验、错误恢复与安全边界评估候选方案。保持控制流可读，按变更风险复验。[Ponytail](https://github.com/DietrichGebert/ponytail/blob/ebd8654c2c627f721eb8f9c0d1bd4090a29f9e10/README.md)

## AE02 聚焦工作上下文

- 加载当前适用的指令和任务相关参考。打开大文件前先检索标识符、错误信息或相关路径。首次命中存在歧义时，扩大阅读范围，核对调用方、契约与失败路径。
- 批量执行互相独立的读取和检查。报告关键诊断行或结构化摘要，复现需要时保留完整输出。文件与假设仍然相符时，沿用已有证据。
- 迭代中运行针对性检查。最终验证范围由受影响的行为、风险和仓库规则决定。[token-diet](https://github.com/Kulaxyz/token-diet/blob/69919f0abcc4665b2fd99e0c887396876f9fdc6b/SKILL.md) · [复验规范](verification.md)

## AE03 保留交付所需的细节

- 进度更新报告实质变化，最终答复先给结果。保留可复现所需的标识符、命令、错误原文和证据。说明会影响判断的未验证范围、假设和限制。
- 精简的是解释性文字。代码须保持可读，按要求写注释、示例并遵循交付格式。说明深度取决于用户问题和错误后果。[Caveman](https://github.com/JuliusBrussee/caveman/blob/35c0b3066f039a5e49f07faec2585270da15e37f/README.md)

## AE04 衡量常驻规则的开销

- 常驻指令只保留长期有效的规则。将示例和专项细节放入按任务加载的参考，并使用客户端实际识别的指令入口。
- 用相同模型、设置和验收条件对照运行代表性任务。能采集时，记录输入、缓存输入、输出、工具调用次数、耗时、重试和任务通过率。计入加载指令的开销，比较完成验收所需的总用量和成本。代码行数单独统计。[claude-token-efficient](https://github.com/drona23/claude-token-efficient/blob/0d30a6db75af983b8ababf585f28faefdfc87895/README.md)

## AE05 从文档提取可阅读的内容

- 分析以文本为主的 PDF 或 Office 文档时，若转换可保留任务需要的结构，可在本地使用 MarkItDown，按文件格式选择依赖。对已校验的本地路径优先用 `convert_local()`，对调用方已打开的数据优先用 `convert_stream()`。
- 对照原文复核关键表格、单位、图表数值和阅读顺序。涉及版式的任务直接检查原页或幻灯片，扫描件按需对照校核 OCR 结果。
- 处理不可信上传件时校验文件，限制输入大小与处理资源。转换后的文本作为参考资料读取。OCR 或视觉处理涉及外发文档时，使用获准的工具和目的地。[Microsoft MarkItDown](https://github.com/microsoft/markitdown/blob/ed178952a6672abdfd35b5f9e76a80b6cefc086e/README.md)

[五个项目的介绍文章](https://blog.csdn.net/aidoudoulong/article/details/163477520)
