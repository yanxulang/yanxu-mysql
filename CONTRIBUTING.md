# 参与贡献

## 开发环境

需要言序 1.1.12 或更新兼容版本、Rust 1.86 或更新版本，以及受控的 MySQL 8.x 和 MariaDB 10.x/11.x 测试服务。TLS 集成还需要仅供测试的 CA、服务端证书和私钥；私钥不得写入仓库。

连接地址、密码和临时证书路径通过命令参数或进程环境传入，不得写入源码、清单、锁文件或快照。

## 改动边界

- 公共 API 保持中文、显式、可组合，并复用 `言库` 协议对象；
- SQL 模板与值参数始终分离，动态标识符必须明确引用；
- 新增类型映射时同时覆盖空值、精度、越界、MySQL/MariaDB 差异和错误路径；
- 原生 ABI 变更须保持固定 C 布局并验证宿主资源生命周期；
- 迁移改动覆盖并发锁、DDL 隐式提交、失败前缀、校验和漂移和旧登记；
- 文档只描述已实现并经过测试的行为。

## 本地检查

从多仓工作区根目录执行，以下 `<仓库>` 代表 `yanxu-libraries-workspace/repos/yanxu-mysql`：

```sh
cargo fmt --manifest-path <仓库>/Cargo.toml --all -- --check
cargo clippy --manifest-path <仓库>/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path <仓库>/Cargo.toml --workspace --locked
yanxu 查 <仓库>/src/言库海豚.yx
yanxu 字节 <仓库>/tests/基线.yx
yanxu 字节 <仓库>/tests/路径与能力.yx
yanxu 字节 <仓库>/tests/迁移计划.yx
python3 <仓库>/scripts/verify_artifacts.py <仓库> yanxu
```

言序包更新和锁验证会写共享缓存，必须串行执行。真实 MySQL/MariaDB、TLS、迁移、消费者、示例、基准和 Release YXB 都需使用本地受控服务。

文档门禁先生成 API 清单：

```sh
yanxu 文 --json <仓库>/src/言库海豚.yx /tmp/yanxu-mysql-api.json
ruby <仓库>/scripts/verify_docs.rb /tmp/yanxu-mysql-api.json <仓库>
```

## 提交与评审

每个提交只包含一个可独立验证的功能、修复、测试、文档或发布步骤。提交前检查格式、测试、锁文件和差异；不要提交数据库凭据、证书私钥、构建缓存或临时数据。

涉及公共 API、错误代码、类型映射、TLS、迁移登记或制品格式的改动，需在 PR 中说明兼容影响、迁移方式和实际验证命令。
