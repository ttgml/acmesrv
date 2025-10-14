# ACME服务器测试套件

这个目录包含了ACME服务器的完整测试套件，用于验证服务器的各种功能和安全特性。

## 测试文件说明

### 核心工具模块
- **`acme_test_utils.py`** - 测试工具模块，包含所有测试文件共享的通用函数：
  - `generate_keypair()` - 生成RSA密钥对
  - `create_jws()` - 创建JWS签名
  - `get_nonce()` - 获取nonce值
  - `create_account()` - 创建ACME账户
  - `create_order()` - 创建证书订单
  - `get_authorization()` - 获取授权信息
  - `validate_challenge()` - 验证挑战
  - `finalize_order()` - 完成订单
  - `get_certificate()` - 获取证书

### 功能测试
- **`test_new_order_simple.py`** - 测试新订单端点的空时间字段处理
- **`test_real_simple.py`** - 测试使用有效密钥的真实账户创建流程
- **`test_finalize_issue.py`** - 测试混合域名订单的finalize问题
- **`test_key_authorization.py`** - 测试HTTP-01和DNS-01挑战的验证文本计算

### 综合测试套件（整合后）
- **`test_security_comprehensive.py`** - 综合安全测试套件（整合证书安全、域名验证、CSR验证、通配符挑战等安全相关测试）
- **`test_domain_boundary.py`** - 域名边界测试套件（整合通配符域名、下划线域名、无效域名、特殊域名等边界情况测试）
- **`test_account_boundary.py`** - 账户边界测试套件（整合新账户创建、Caddy边界情况、重复账户等账户相关边界测试）

### 交互式测试
- **`test_manual_http01_final.py`** - 交互式HTTP-01挑战测试（使用第三方私钥）

### 验证工具
- **`verify_third_party_key.py`** - 第三方私钥Key Authorization验证工具

## 使用方法

### 前提条件
确保ACME服务器正在运行：
```bash
go build
./acmesrv server --ca ca.pem --key ca.key
```

### 运行单个测试
```bash
cd test
python3 test_new_order_simple.py
```

### 运行所有测试
```bash
cd test
for test in test_*.py; do
    echo "运行 $test..."
    python3 "$test"
done
```

### 环境变量
- `ACME_SERVER_URL` - 设置ACME服务器URL（默认：http://localhost:8080）

## 测试覆盖范围

### 协议合规性
- ✅ ACME协议基本流程（账户创建、订单创建、挑战验证、证书签发）
- ✅ JWS签名和验证
- ✅ Nonce管理
- ✅ 错误处理

### 域名验证
- ✅ 通配符域名处理（*.example.com）
- ✅ 普通域名处理（example.com）
- ✅ 混合域名订单
- ✅ 域名格式验证（拒绝无效域名）

### 挑战类型
- ✅ HTTP-01挑战
- ✅ DNS-01挑战
- ✅ 通配符域名强制使用DNS-01挑战
- ✅ 普通域名使用HTTP-01挑战

### 安全性（整合到test_security_comprehensive.py）
- ✅ CSR验证
- ✅ 证书主题验证
- ✅ 证书扩展验证
- ✅ 域名合规性检查
- ✅ 输入验证和清理
- ✅ 边界情况处理

### 边界条件（按类别整合）
#### 域名边界测试（test_domain_boundary.py）
- ✅ 超长域名处理
- ✅ 特殊字符域名处理
- ✅ 下划线域名RFC合规性
- ✅ 通配符域名边界情况

#### 账户边界测试（test_account_boundary.py）
- ✅ 空payload处理
- ✅ 格式错误contact处理
- ✅ 缺少termsOfServiceAgreed处理
- ✅ 重复账户处理
- ✅ Caddy原始payload格式处理
- ✅ onlyReturnExisting场景处理

#### 订单和协议边界
- ✅ 空时间字段处理
- ✅ 订单状态管理

## 测试架构

重构后的测试采用模块化设计：

1. **共享工具模块** (`acme_test_utils.py`) - 避免代码重复
2. **独立测试文件** - 每个文件专注于特定功能测试
3. **清晰的测试函数** - 每个测试函数有明确的目标和断言
4. **详细的输出** - 提供测试进度和结果反馈

## 添加新测试

要添加新的测试，请遵循以下步骤：

1. 在 `acme_test_utils.py` 中添加通用的辅助函数
2. 创建新的测试文件，以 `test_` 开头
3. 从 `acme_test_utils` 导入所需函数
4. 实现具体的测试逻辑
5. 在文件末尾添加 `main()` 函数作为入口点

示例模板：
```python
#!/usr/bin/env python3
"""
测试描述
"""

import requests
from acme_test_utils import generate_keypair, create_jws, get_nonce, create_account

DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def test_something():
    """测试某个功能"""
    print("🧪 测试某个功能")
    # 测试逻辑
    return True

def main():
    """主测试函数"""
    print("🚀 开始测试")
    success = test_something()
    print("✅ 测试完成" if success else "❌ 测试失败")

if __name__ == "__main__":
    main()
```