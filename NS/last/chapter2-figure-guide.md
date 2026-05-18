# 第二章配图直接使用说明

## 1. 文件用途

本文档已经整理为可直接用于 Gemini 出图的作图文件。使用时不需要再自行拆分 S-C-S-S 结构，也不需要重新组织语言。你只需要按图号选择对应提示词，直接复制到 Gemini 中生成草图即可。

本文件的目标不是一次生成最终发表图，而是先生成结构正确、逻辑清楚、便于后续在 PPT 或 Illustrator 中重绘的草图。

---

## 2. 使用方法

建议按以下顺序使用：

1. 先复制“直接给 Gemini 的完整提示词”。
2. 如果 Gemini 第一版图结构不稳，再追加“二次修正提示词”。
3. 出图后对照“出图检查清单”检查结构是否正确。
4. 最后在 PPT 中按文档图号、图题和逻辑重绘。

建议优先生成以下三张图：

1. 图 2-1 系统总体架构、部署结构与信任边界示意图。
2. 图 2-2 Kerberos 六步认证授权流程图。
3. 图 2-4 转账业务处理时序图。

这三张图足以支撑第二章最核心的三条主线：

- 系统总体结构。
- 认证授权主线。
- 业务处理主线。

---

## 3. 第二章插图总表

| 图号 | 图名 | 建议插入位置 | 作用 |
| --- | --- | --- | --- |
| 图 2-1 | 系统总体架构、部署结构与信任边界示意图 | 2.1.3 后 | 总览系统角色、部署结构和信任关系 |
| 图 2-2 | Kerberos 六步认证授权流程图 | 2.2.2 后 | 展示认证授权主线 |
| 图 2-3 | 会话语义与票据生命周期示意图 | 2.2.3 后 | 展示 Session_ID、Ticket_v 与会话边界 |
| 图 2-4 | 转账业务处理时序图 | 2.3.2 后 | 展示 V 端固定处理顺序 |
| 图 2-5 | 安全机制与运行治理闭环示意图 | 2.4.4 后 | 总结第二章后半部分的治理逻辑 |

---

## 4. 图 2-1 直接使用版

### 4.1 图名与位置

图名：图 2-1 系统总体架构、部署结构与信任边界示意图

建议位置：第二章 2.1.3 后

### 4.2 这张图要表达什么

这张图要解决的是“读者第一眼如何看懂系统整体”。图中必须同时交代：

- 4 台电脑上的 7 个进程部署关系。
- Client、AS、TGS、V、AS_ROOT 五类角色关系。
- 认证链路与业务链路的差别。
- Kc、Ktgs、Kv、SKc、PKroot 的基本信任边界。

### 4.3 直接给 Gemini 的完整提示词

请为一篇软件设计说明书绘制一张学术风格的信息图，主题是“分布式 Kerberos+RSA 银行转账系统的系统总体架构、部署结构与信任边界示意图”。图中需要同时表达 4 台电脑上的 7 个进程部署、认证链路、业务链路以及关键密钥和证书信任关系。整体采用横向信息图布局。上层画四个并列的计算机容器，分别标注 Computer A、Computer B、Computer C、Computer D。Computer A 内包含 Client-A 和 AS，Computer B 内包含 Client-B 和 TGS，Computer C 内包含 Client-C 和 V，Computer D 内包含 Client-D。中间用清晰箭头表示认证链路从 Client 到 AS，再到 TGS，再到 V 的衔接关系，同时用单独高亮箭头表示业务链路 Client 到 V。右侧或下方放一个信任边界说明区，列出 C-AS 共享 Kc，AS-TGS 共享 Ktgs，TGS-V 共享 Kv，Client 持有 SKc，V 持有 PKroot，AS_ROOT 作为独立信任源或证书签发中心。整体风格要干净、理性、适合课程设计答辩 PPT 重绘，白底或浅灰底，蓝色和墨绿色作为主色，少量橙色用于突出关键链路，线条简洁，模块框规则，接近矢量信息图，不要拟物，不要 3D，不要赛博风。必须保证文字位置清晰，节点命名准确，突出 Client、AS、TGS、V、AS_ROOT 五类角色。必须显示认证链路和业务链路的区别，必须显示 4 台电脑和 7 个进程的部署关系。不要画成艺术海报，不要加入无关装饰，不要出现代码片段，不要出现第四章数据结构细节。Please make it look like a clean academic software architecture diagram, vector infographic style, minimal decoration, logical layout first, easy to redraw in PowerPoint.

### 4.4 二次修正提示词

如果第一版图结构不够稳，可以继续追加：

- 请减少装饰元素，只保留计算机容器、角色框、箭头和信任边界说明。
- 请把认证链路和业务链路用两种明显不同颜色区分。
- 请让 AS_ROOT 更像信任源，不要把它画成普通运行节点。
- 请增强 4 台电脑和 7 个进程的部署可读性。

### 4.5 出图检查清单

- 是否出现了 Computer A、B、C、D。
- 是否出现了 Client-A、Client-B、Client-C、Client-D、AS、TGS、V。
- 是否明确区分了认证链路和业务链路。
- 是否标出了 Kc、Ktgs、Kv、SKc、PKroot 或等价信任说明。
- 是否没有混入过细协议字段。

---

## 5. 图 2-2 直接使用版

### 5.1 图名与位置

图名：图 2-2 Kerberos 六步认证授权流程图

建议位置：第二章 2.2.2 后

### 5.2 这张图要表达什么

这张图要解决的是“认证授权主线是否清楚”。图中必须让人直接看懂：

- 六步分别是什么。
- TGT、Kctgs、Ticket_v、Kcv、Session_ID 在哪一步出现。
- Step 4 起进入正式会话。
- 前四步是建立会话，后两步是会话内执行业务。

### 5.3 直接给 Gemini 的完整提示词

请绘制一张用于软件设计说明书第二章的 Kerberos 六步认证授权流程图，展示 Client、AS、TGS、V 之间的六步交互，以及 TGT、Kctgs、Ticket_v、Kcv、Session_ID 的流转关系。采用标准纵向时序图布局。顶部从左到右依次放置 C、AS、TGS、V 四个参与方。纵向用 6 条编号箭头表示 Step 1 到 Step 6。Step 1 标注 AS_REQ，Step 2 标注 AS_REP 并注明返回 TGT 和 Kctgs，Step 3 标注 TGS_REQ，Step 4 标注 TGS_REP 并注明返回 Ticket_v、Kcv、Session_ID，Step 5 标注 V_REQ，Step 6 标注 V_REP。Step 1 到 Step 3 旁边标注 Session_ID=0，Step 4 下方用明显但简洁的提示框标注 Step 4 起进入正式会话。图中要突出“前四步建立可信业务会话，后两步在会话内执行业务”的两段式结构。风格采用学术型时序图风格，线条简洁，黑灰主线配浅蓝色高亮，重点节点和关键载荷可用浅橙色标签，整体视觉清晰、逻辑优先、便于在 PPT 中复刻。不要加入过多报文字段，不要混入业务签名校验细节，不要画成卡通人物，不要加入无关背景。Please make it look like a clean academic sequence diagram, vector infographic style, minimal decoration, clear labels, easy to redraw in PowerPoint.

### 5.4 二次修正提示词

- 请在 Step 4 和 Step 5 之间增加“会话建立完成”的分隔标记。
- 请减少文字密度，只保留关键对象名。
- 请让 Session_ID=0 与 Step 4 起生效的对比更明显。
- 请让六个步骤的编号更醒目。

### 5.5 出图检查清单

- 是否出现了 C、AS、TGS、V。
- 是否完整出现了 6 个步骤。
- 是否出现了 TGT、Kctgs、Ticket_v、Kcv、Session_ID。
- 是否标出 Step 1-3 的 Session_ID=0。
- 是否标出 Step 4 起进入正式会话。

---

## 6. 图 2-3 直接使用版

### 6.1 图名与位置

图名：图 2-3 会话语义与票据生命周期示意图

建议位置：第二章 2.2.3 后

### 6.2 这张图要表达什么

这张图要解决的是“会话到底绑定什么”。图中要让人看明白：

- Session_ID 从 Step 4 起生效。
- 会话绑定 Ticket_v，不绑定 TCP 连接。
- 票据有效期决定业务会话有效期。
- 重新申请 Ticket_v 才会进入新的 Session_ID。

### 6.3 直接给 Gemini 的完整提示词

请绘制一张会话语义与票据生命周期示意图，用于解释 Ticket_v、Session_ID、业务会话和 TCP 连接之间的关系，突出“会话绑定票据而不绑定连接”的设计思想。采用横向时间轴布局。左侧标出 Step 1、Step 2、Step 3、Step 4、Step 5、Step 6，右侧继续延伸出多次业务请求。用一条长条表示 Ticket_v 有效期，从 Step 4 开始生效。用另一条醒目的条表示 Session_ID 生命周期，与 Ticket_v 生命周期对齐。下方画两到三段分开的 TCP connection 条，表示连接可以断开和重建，但只要 Ticket_v 仍有效，Session_ID 仍保持有效。右端再画一个新 Ticket_v 生成的分支，引出 new Session_ID。图中必须显示 Session_ID 在 Step 4 前为 0，在 Step 4 起正式生效。必须突出 Ticket_v 生命周期决定业务会话生命周期。必须强调重建 TCP 连接不等于新会话，重新申请 Ticket_v 才等于新会话。风格采用清晰的时间语义图风格，类似教材中的协议生命周期图，浅蓝、浅绿和灰色为主，重点事件用橙色标注，结构严谨，注释少而精。不要加入过多正文，不要画成复杂网络图，也不要做成单纯时序图。Please make it look like a clean academic lifecycle diagram, vector style, logical timeline first, easy to redraw in PowerPoint.

### 6.4 二次修正提示词

- 请强化 Ticket_v 生命周期和 Session_ID 生命周期的对齐关系。
- 请让 TCP 连接的断开与重建更明显，但不要影响主图清晰度。
- 请明确区分 old Session_ID 和 new Session_ID。
- 请减少装饰，让图更像教材中的协议语义图。

### 6.5 出图检查清单

- 是否标出了 Step 1-6。
- 是否标出了 Ticket_v 有效期。
- 是否标出了 Session_ID 生命周期。
- 是否体现了 TCP 连接可重建但会话不变。
- 是否体现了新 Ticket_v 对应 new Session_ID。

---

## 7. 图 2-4 直接使用版

### 7.1 图名与位置

图名：图 2-4 转账业务处理时序图

建议位置：第二章 2.3.2 后

### 7.2 这张图要表达什么

这张图要解决的是“V 端到底按什么顺序处理请求”。图中必须让人看懂：

- V_REQ 到达后，V 的内部处理步骤是什么。
- 为什么要先认证、后验签、再记账。
- 幂等、结果固化和响应返回在整个链条中的位置。

### 7.3 直接给 Gemini 的完整提示词

请绘制一张银行转账业务处理时序图，用于软件设计说明书第二章，主题是 V 节点在收到 V_REQ 后如何按照固定顺序完成会话校验、签名校验、幂等判定、账务处理和结果返回。图中左侧只保留 Client 和 V 两个参与方，Client 向 V 发送 V_REQ，V 向 Client 返回 V_REP。V 的内部采用纵向阶段框展开，依次为会话与票据合法性确认、业务报文解封与内容提取、请求主体真实性校验、幂等与冲突判定、业务规则校验与账务处理、结果固化与响应返回。每个阶段之间使用清晰向下箭头连接。在右侧增加一条简化失败分支，统一标注为 error return 或 reject。图中必须突出固定顺序不可交换。风格采用简洁的业务时序信息图风格，白底、灰黑线条、蓝绿色阶段框，关键风险阶段如幂等和验签可用浅橙色突出，整体适合技术报告和答辩幻灯片。不要画成复杂 UML 细节图，不要加入第四章的数据表字段，不要画成卡通界面。Please make it look like a clean academic business sequence diagram, vector infographic style, logical processing order first, easy to redraw in PowerPoint.

### 7.4 二次修正提示词

- 请把六个处理阶段排成更加稳定的纵向顺序。
- 请让失败路径更简洁，不要分叉过多。
- 请突出会话校验、签名校验、幂等判定、账务处理四个关键阶段。
- 请减少图中的无关说明文字。

### 7.5 出图检查清单

- 是否出现了 Client、V、V_REQ、V_REP。
- 是否出现了 6 个内部处理阶段。
- 是否强调了固定顺序不可交换。
- 是否体现了失败路径统一进入错误返回或拒绝执行。
- 是否没有混入过多实现级细节。

---

## 8. 图 2-5 直接使用版

### 8.1 图名与位置

图名：图 2-5 安全机制与运行治理闭环示意图

建议位置：第二章 2.4.4 后

### 8.2 这张图要表达什么

这张图要解决的是“第二章后半部分如何收束”。图中必须让人看懂：

- 认证、加密、完整性、签名、证书不是零散机制，而是一套协同系统。
- 重放防御、幂等控制、日志和恢复共同构成运行治理闭环。
- 第二章后半部分的安全设计和运行设计是连在一起的。

### 8.3 直接给 Gemini 的完整提示词

请绘制一张安全机制与运行治理闭环示意图，用于软件设计说明书第二章总结部分，展示 Kerberos、DES-CBC、HMAC-SHA256、RSA 签名、证书体系、双层重放防御、幂等控制、审计日志和恢复治理如何形成完整闭环。采用三层结构化闭环布局。上层为 security mechanisms，包括 Kerberos、DES-CBC、HMAC-SHA256、RSA signature、certificate。中层为 business protection，包括 replay defense、idempotency control、consistent response。下层为 operations and recovery，包括 audit log、security events log、configuration and key governance、recovery。用有方向的箭头连接三层，构成 prevention -> protected execution -> audit trace -> recovery feedback 的闭环关系。风格采用清晰的技术治理图风格，适合论文答辩和软件设计文档，偏信息图而非艺术海报。主色建议为深蓝、青绿、浅灰，关键闭环箭头可用橙色强调，整体对称、理性、层次清楚。必须体现三层关系和闭环逻辑，必须保留 Kerberos、DES-CBC、HMAC、RSA、certificate、replay defense、idempotency、audit、recovery 这些核心关键词。不要画成泛泛的网络安全海报，不要加入锁头、盾牌等过度装饰符号，不要出现无关背景纹理。Please make it look like a clean academic governance infographic, vector style, minimal decoration, clear layered logic, easy to redraw in PowerPoint.

### 8.4 二次修正提示词

- 请让三层结构更对称。
- 请让闭环箭头更清楚地表达预防、执行、追踪、恢复四段逻辑。
- 请减少装饰性安全图标。
- 请提高 Kerberos、HMAC、RSA、replay defense、audit、recovery 这些关键词的可辨识度。

### 8.5 出图检查清单

- 是否出现了三层结构。
- 是否出现了 Kerberos、DES-CBC、HMAC、RSA、certificate。
- 是否出现了 replay defense、idempotency、audit、recovery。
- 是否形成了闭环关系而不是零散列表。
- 是否看起来更像技术治理图而不是网络安全海报。

---

## 9. 统一追加约束

如果 Gemini 生成结果偏花哨、偏海报、偏装饰，可以在任意一张图的提示词后统一追加下面这段：

Please make it look like a clean academic software architecture diagram, vector infographic style, minimal decoration, logical layout first, all labels horizontal, easy to redraw in PowerPoint, avoid poster style, avoid fantasy UI, avoid excessive icons.

---

## 10. 实际使用建议

如果你现在时间有限，建议先按下面顺序出图：

1. 图 2-1。
2. 图 2-2。
3. 图 2-4。

如果这三张图已经出得比较稳，再继续补：

4. 图 2-3。
5. 图 2-5。

原因很明确：

- 图 2-1 解决“系统整体看不懂”的问题。
- 图 2-2 解决“认证主线看不懂”的问题。
- 图 2-4 解决“业务主线看不懂”的问题。
- 图 2-3 和图 2-5 属于提高表达完整性的增强图。