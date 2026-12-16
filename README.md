# zeta-security

**安全原语**：可复用安全原语：凭据存储、输出脱敏原语，以及出站（egress）判定与配额记账的钩子接口。具体策略与阈值由应用层注入，本仓不内置产品策略。

> 状态：凭据、脱敏与钩子原语已实现并由本地测试覆盖（Windows DPAPI 路径）；Linux 与 macOS 后端以平台守卫隔离，待 CI 三平台矩阵验证。本仓为独立仓库，由主仓在验收后以 Git submodule 钉版引入组装。

## 功能

- 凭据写入、读取、删除的三平台原语（系统调用直封装，值长上限全平台统一）
- 按注入规则集的输出脱敏原语（match/replace 逐条顺序执行，含流式新增 API）
- egress 与配额的钩子接口与失败关闭语义（含结构化判定要素、原因码与可注入记录 sink）
- 原子文件写入（0600、独占创建、no-follow、分阶段 fsync）、路径边界与持久发件箱纯机制原语

## 非范围

- 产品安全策略、多租户装配（主仓应用层）
- 任何第三方凭据库（明确不引 libsecret）

## 快速开始

首个标签发布前，下游仓库以下列目标方式接入本仓（接口以首个标签冻结的公共头为准）：

```cmake
find_package(zeta-security REQUIRED)
target_link_libraries(your_target PRIVATE zeta_security::zeta_security)
```

## 构建与测试

使用 presets 构建：`cmake --preset dev && cmake --build --preset dev && ctest --preset dev`（另有 `release`、`asan`）。通用命令如下，作为无 preset 环境的回退：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

- 跑单个测试：`ctest --test-dir build -R <pattern>`
- 质量门：测试计数棘轮（只增不减、零未登记跳过）、ASan/UBSan 构建常绿。

## 依赖关系

| 关系 | 内容 |
| --- | --- |
| 上游 | zeta-runtime、zeta-process |
| 下游 | zeta-providers、主仓应用层 |
| 第三方 | 无第三方依赖（凭据后端直封装系统 API） |

- 第三方只经 Git submodule 按锁定提交引入，禁止 FetchContent 与构建期下载。
- 许可证红线：GPL、LGPL、AGPL、MPL 一律先找替代、无替代则自研。

## 开发

参与开发（含 AI 智能体）先读本仓 `AGENTS.md`：它规定了命令、风格、测试与不可逾越的边界。

## 许可证

MIT，见 `LICENSE`。版权持有人行待确认后定稿。

