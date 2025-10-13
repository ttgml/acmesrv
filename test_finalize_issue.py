#!/usr/bin/env python3
"""
测试finalize问题：混合域名订单的挑战验证策略
重现问题：sss.com, *.sss.com 订单finalize失败
"""

import json
import base64
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import os
import time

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

def validate_challenge(private_key, account_url, challenge_url):
    """验证挑战"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": challenge_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        challenge_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"验证挑战失败: {response.status_code} - {response.text}")
    
    return response.json()

def get_order(private_key, account_url, order_url):
    """获取订单详情"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": order_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.get(
        order_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取订单失败: {response.status_code} - {response.text}")
    
    return response.json()

def finalize_order(private_key, account_url, finalize_url, csr_data):
    """完成订单"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 创建CSR payload
    csr_b64 = base64.urlsafe_b64encode(csr_data).decode('utf-8').rstrip('=')
    finalize_payload = {
        "csr": csr_b64
    }
    
    print(f"📄 CSR base64长度: {len(csr_b64)}")
    print(f"📄 CSR base64前50字符: {csr_b64[:50]}...")
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": finalize_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, finalize_payload, protected_header)
    
    response = requests.post(
        finalize_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"完成订单失败: {response.status_code} - {response.text}")
    
    return response.json()

def generate_csr(domain_names):
    """生成CSR"""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    
    # 生成新的私钥用于CSR
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # 创建主题名称（使用第一个域名作为CN）
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domain_names[0]),
    ])
    
    # 创建CSR构建器
    csr_builder = x509.CertificateSigningRequestBuilder()
    csr_builder = csr_builder.subject_name(subject)
    
    # 添加所有域名作为SAN
    san_list = []
    for domain in domain_names:
        san_list.append(x509.DNSName(domain))
    
    csr_builder = csr_builder.add_extension(
        x509.SubjectAlternativeName(san_list),
        critical=False,
    )
    
    # 签名CSR
    csr = csr_builder.sign(private_key, hashes.SHA256())
    
    # 返回DER格式的CSR
    return csr.public_bytes(serialization.Encoding.DER)

def test_mixed_domain_finalize():
    """测试混合域名finalize问题"""
    print("🧪 测试混合域名finalize问题")
    print("=" * 60)
    print("场景：申请 sss.com 和 *.sss.com 证书")
    print("期望：每个域名只需要验证一个挑战即可finalize")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建混合域名订单
        identifiers = [
            {"type": "dns", "value": "sss.com"},
            {"type": "dns", "value": "*.sss.com"}
        ]
        
        order_data, order_url = create_order(private_key, account_url, identifiers)
        print(f"✅ 混合订单创建成功: {order_url}")
        print(f"订单状态: {order_data.get('status')}")
        
        # 获取授权详情
        authz_urls = order_data.get('authorizations', [])
        print(f"\n📋 发现 {len(authz_urls)} 个授权")
        
        # 检查每个授权的挑战
        total_challenges = 0
        for i, authz_url in enumerate(authz_urls):
            print(f"\n检查授权 {i+1}: {authz_url}")
            
            authz_data = get_authorization(private_key, account_url, authz_url)
            challenges = authz_data.get('challenges', [])
            
            print(f"域名: {authz_data.get('identifier', {}).get('value')}")
            print(f"通配符: {authz_data.get('wildcard', False)}")
            print(f"挑战数量: {len(challenges)}")
            
            for j, challenge in enumerate(challenges):
                print(f"  挑战 {j+1}: {challenge.get('type')} - {challenge.get('status')}")
            
            total_challenges += len(challenges)
            
            # 模拟客户端行为：对每个域名只验证一个挑战
            if len(challenges) > 0:
                # 选择第一个挑战进行验证（模拟客户端行为）
                challenge_to_validate = challenges[0]
                print(f"  🎯 选择验证: {challenge_to_validate.get('type')}")
                
                # 验证挑战
                result = validate_challenge(private_key, account_url, challenge_to_validate.get('url'))
                print(f"  ✅ 挑战验证结果: {result.get('status')}")
        
        print(f"\n📊 总计挑战数量: {total_challenges}")
        print("等待服务端处理...")
        time.sleep(2)
        
        # 检查订单状态
        print(f"\n🔍 检查订单状态...")
        order_data = get_order(private_key, account_url, order_url)
        print(f"订单状态: {order_data.get('status')}")
        
        if order_data.get('status') == 'ready':
            print("✅ 订单状态为ready，可以finalize")
            
            # 尝试finalize
            finalize_url = order_data.get('finalize')
            if finalize_url:
                print(f"\n🚀 尝试finalize订单...")
                try:
                    csr_data = generate_csr(["sss.com", "*.sss.com"])
                    result = finalize_order(private_key, account_url, finalize_url, csr_data)
                    print(f"✅ finalize成功！")
                    print(f"证书URL: {result.get('certificate')}")
                    return True
                except Exception as e:
                    print(f"❌ finalize失败: {e}")
                    return False
        else:
            print(f"❌ 订单状态不是ready: {order_data.get('status')}")
            print("这证明了问题的存在：服务端要求所有挑战都验证，但客户端只验证每个域名一个")
            return False
        
    except Exception as e:
        print(f"❌ 测试失败: {e}")
        return False

def main():
    print("🚀 混合域名finalize问题测试")
    print(f"服务器URL: {DEFAULT_BASE_URL}")
    
    success = test_mixed_domain_finalize()
    
    print("\n" + "=" * 60)
    print("📊 测试总结")
    print("=" * 60)
    
    if success:
        print("✅ 测试通过 - finalize逻辑正确")
    else:
        print("❌ 测试失败 - 需要修复finalize逻辑")
        print("问题：服务端要求所有挑战都验证通过，但客户端通常只验证每个域名一个挑战")
    
    return 0 if success else 1

if __name__ == "__main__":
    exit(main())