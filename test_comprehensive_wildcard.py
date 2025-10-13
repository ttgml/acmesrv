#!/usr/bin/env python3
"""
全面测试通配符域名挑战类型选择逻辑
验证所有场景下的正确行为
"""

import json
import base64
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import os

# 默认服务器URL
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 获取公钥参数
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    # 转换为Base64URL编码
    n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, byteorder='big')
    e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, byteorder='big')
    
    n_b64 = base64.urlsafe_b64encode(n_bytes).decode('utf-8').rstrip('=')
    e_b64 = base64.urlsafe_b64encode(e_bytes).decode('utf-8').rstrip('=')
    
    return private_key, n_b64, e_b64

def create_jws(private_key, payload, protected_header):
    """创建JWS签名"""
    # 编码头部
    protected_b64 = base64.urlsafe_b64encode(
        json.dumps(protected_header).encode('utf-8')
    ).decode('utf-8').rstrip('=')
    
    # 编码载荷
    if isinstance(payload, str) and payload == "":
        payload_b64 = ""
    else:
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode('utf-8')
        ).decode('utf-8').rstrip('=')
    
    # 创建签名输入
    signature_input = f"{protected_b64}.{payload_b64}"
    
    # 创建签名
    signature = private_key.sign(
        signature_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    signature_b64 = base64.urlsafe_b64encode(signature).decode('utf-8').rstrip('=')
    
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64
    }

def create_account(private_key, n_b64, e_b64):
    """创建ACME账户"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    account_payload = {
        "contact": ["mailto:test@example.com"],
        "termsOfServiceAgreed": True
    }
    
    protected_header = {
        "alg": "RS256",
        "jwk": {
            "kty": "RSA",
            "n": n_b64,
            "e": e_b64
        },
        "url": f"{DEFAULT_BASE_URL}/new-account",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, account_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-account",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        raise Exception(f"创建账户失败: {response.status_code} - {response.text}")
    
    return response.json(), response.headers.get('Location')

def create_order(private_key, account_url, identifiers):
    """创建订单"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    order_payload = {
        "identifiers": identifiers
    }
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": f"{DEFAULT_BASE_URL}/new-order",
        "nonce": nonce
    }
    
    jws = create_jws(private_key, order_payload, protected_header)
    
    response = requests.post(
        f"{DEFAULT_BASE_URL}/new-order",
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 201:
        raise Exception(f"创建订单失败: {response.status_code} - {response.text}")
    
    return response.json(), response.headers.get('Location')

def get_authorization(private_key, account_url, authz_url):
    """获取授权详情"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": authz_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.get(
        authz_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取授权失败: {response.status_code} - {response.text}")
    
    return response.json()

def test_scenario(name, identifiers, expected_results):
    """测试特定场景"""
    print(f"\n🧪 {name}")
    print("=" * 60)
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建订单
        order_data, order_url = create_order(private_key, account_url, identifiers)
        print(f"✅ 订单创建成功: {order_url}")
        print(f"标识符: {[id['value'] for id in identifiers]}")
        
        # 检查每个授权
        authz_urls = order_data.get('authorizations', [])
        all_passed = True
        
        for i, authz_url in enumerate(authz_urls):
            print(f"\n📋 检查授权 {i+1}: {identifiers[i]['value']}")
            
            authz_data = get_authorization(private_key, account_url, authz_url)
            
            # 检查通配符标识
            is_wildcard = authz_data.get('wildcard', False)
            expected_wildcard = expected_results[i].get('wildcard', False)
            
            if is_wildcard == expected_wildcard:
                print(f"✅ 通配符标识正确: {is_wildcard}")
            else:
                print(f"❌ 通配符标识错误: 期望 {expected_wildcard}, 实际 {is_wildcard}")
                all_passed = False
            
            # 检查挑战类型
            challenges = authz_data.get('challenges', [])
            challenge_types = [c['type'] for c in challenges]
            expected_types = expected_results[i].get('challenges', [])
            
            if set(challenge_types) == set(expected_types):
                print(f"✅ 挑战类型正确: {challenge_types}")
            else:
                print(f"❌ 挑战类型错误: 期望 {expected_types}, 实际 {challenge_types}")
                all_passed = False
                
            # 检查挑战数量
            expected_count = len(expected_types)
            actual_count = len(challenge_types)
            
            if actual_count == expected_count:
                print(f"✅ 挑战数量正确: {actual_count}")
            else:
                print(f"❌ 挑战数量错误: 期望 {expected_count}, 实际 {actual_count}")
                all_passed = False
        
        if all_passed:
            print(f"\n✅ {name} - 全部测试通过！")
        else:
            print(f"\n❌ {name} - 部分测试失败！")
        
        return all_passed
        
    except Exception as e:
        print(f"❌ 测试失败: {e}")
        return False

def main():
    print("🚀 全面测试通配符域名挑战类型选择")
    print(f"服务器URL: {DEFAULT_BASE_URL}")
    
    # 测试场景定义
    test_scenarios = [
        {
            "name": "场景1: 普通域名",
            "identifiers": [
                {"type": "dns", "value": "www.example.com"}
            ],
            "expected": [
                {
                    "wildcard": False,
                    "challenges": ["http-01", "dns-01"]  # 普通域名应该有两个挑战选项
                }
            ]
        },
        {
            "name": "场景2: 通配符域名",
            "identifiers": [
                {"type": "dns", "value": "*.example.com"}
            ],
            "expected": [
                {
                    "wildcard": True,
                    "challenges": ["dns-01"]  # 通配符域名只能有dns-01
                }
            ]
        },
        {
            "name": "场景3: 混合域名（通配符+普通）",
            "identifiers": [
                {"type": "dns", "value": "*.simple.com"},
                {"type": "dns", "value": "simple.com"}
            ],
            "expected": [
                {
                    "wildcard": True,
                    "challenges": ["dns-01"]  # 通配符域名只能有dns-01
                },
                {
                    "wildcard": False,
                    "challenges": ["http-01", "dns-01"]  # 普通域名应该有两个挑战选项
                }
            ]
        },
        {
            "name": "场景4: 多个普通域名",
            "identifiers": [
                {"type": "dns", "value": "api.example.com"},
                {"type": "dns", "value": "www.example.com"}
            ],
            "expected": [
                {
                    "wildcard": False,
                    "challenges": ["http-01", "dns-01"]
                },
                {
                    "wildcard": False,
                    "challenges": ["http-01", "dns-01"]
                }
            ]
        },
        {
            "name": "场景5: 多个通配符域名",
            "identifiers": [
                {"type": "dns", "value": "*.api.example.com"},
                {"type": "dns", "value": "*.www.example.com"}
            ],
            "expected": [
                {
                    "wildcard": True,
                    "challenges": ["dns-01"]
                },
                {
                    "wildcard": True,
                    "challenges": ["dns-01"]
                }
            ]
        }
    ]
    
    # 运行所有测试场景
    all_passed = True
    results = []
    
    for scenario in test_scenarios:
        result = test_scenario(
            scenario["name"],
            scenario["identifiers"],
            scenario["expected"]
        )
        results.append(result)
        if not result:
            all_passed = False
    
    # 总结报告
    print("\n" + "=" * 60)
    print("📊 测试总结报告")
    print("=" * 60)
    
    for i, (scenario, result) in enumerate(zip(test_scenarios, results)):
        status = "✅ 通过" if result else "❌ 失败"
        print(f"{i+1}. {scenario['name']}: {status}")
    
    if all_passed:
        print(f"\n🎉 所有测试场景通过！通配符域名挑战类型选择逻辑正确。")
        return 0
    else:
        print(f"\n💥 部分测试场景失败！需要进一步修复。")
        return 1

if __name__ == "__main__":
    exit(main())