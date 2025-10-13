#!/usr/bin/env python3
"""
测试CSR验证安全性
验证用户不能验证一个域名但申请另一个域名的证书
"""

import json
import base64
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
import time

DEFAULT_BASE_URL = "http://localhost:8080"

def base64url_encode(data):
    """Base64URL编码"""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    public_key = private_key.public_key()
    public_numbers = public_key.public_numbers()
    
    n_bytes = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, 'big')
    e_bytes = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, 'big')
    
    n_b64 = base64url_encode(n_bytes)
    e_b64 = base64url_encode(e_bytes)
    
    return private_pem.decode('utf-8'), n_b64, e_b64

def create_jws(private_key_pem, payload, protected_header):
    """创建JWS签名"""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    import json
    
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'), 
        password=None
    )
    
    protected_b64 = base64url_encode(json.dumps(protected_header))
    payload_b64 = base64url_encode(json.dumps(payload) if isinstance(payload, dict) else payload)
    
    signature_input = f"{protected_b64}.{payload_b64}"
    signature = private_key.sign(
        signature_input.encode('utf-8'),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    signature_b64 = base64url_encode(signature)
    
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
        "status": "",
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
    
    if response.status_code not in [200, 201]:
        raise Exception(f"创建账户失败: {response.status_code} - {response.text}")
    
    account_url = response.headers.get('Location')
    return response.json(), account_url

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
    
    order_url = response.headers.get('Location')
    return response.json(), order_url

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
    
    jws = create_jws(private_key, {}, protected_header)
    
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

def generate_csr_for_domain(domain_names):
    """为指定域名生成CSR"""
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

def finalize_order(private_key, account_url, finalize_url, csr_data):
    """完成订单"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    nonce = nonce_response.headers.get('Replay-Nonce')
    
    # 创建CSR payload
    csr_b64 = base64.urlsafe_b64encode(csr_data).decode('utf-8').rstrip('=')
    finalize_payload = {
        "csr": csr_b64
    }
    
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

def test_security_csr_validation():
    """测试CSR验证安全性"""
    print("🔒 测试CSR验证安全性")
    print("=" * 60)
    print("场景1：验证aa.com，但尝试申请bb.com的证书")
    print("期望：应该失败，因为CSR中的域名不在订单中")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        print(f"✅ 账户创建成功: {account_url}")
        
        # 创建只包含aa.com的订单
        identifiers = [
            {"type": "dns", "value": "aa.com"}
        ]
        
        order_data, order_url = create_order(private_key, account_url, identifiers)
        print(f"✅ 订单创建成功: {order_url}")
        print(f"订单中的域名: {[id['value'] for id in order_data.get('identifiers', [])]}")
        
        # 获取授权并验证aa.com
        authz_urls = order_data.get('authorizations', [])
        print(f"\n📋 发现 {len(authz_urls)} 个授权")
        
        for authz_url in authz_urls:
            authz_data = get_authorization(private_key, account_url, authz_url)
            challenges = authz_data.get('challenges', [])
            
            print(f"验证域名: {authz_data.get('identifier', {}).get('value')}")
            
            if challenges:
                challenge = challenges[0]  # 选择第一个挑战
                result = validate_challenge(private_key, account_url, challenge.get('url'))
                print(f"✅ 挑战验证结果: {result.get('status')}")
        
        # 等待订单状态变为ready
        print("\n⏳ 等待订单状态变为ready...")
        time.sleep(2)
        
        order_data = get_order(private_key, account_url, order_url)
        print(f"订单状态: {order_data.get('status')}")
        
        if order_data.get('status') == 'ready':
            print("✅ 订单状态为ready，尝试恶意finalize...")
            
            # 尝试为bb.com生成CSR（而不是订单中的aa.com）
            malicious_csr = generate_csr_for_domain(["bb.com"])
            finalize_url = order_data.get('finalize')
            
            try:
                result = finalize_order(private_key, account_url, finalize_url, malicious_csr)
                print("❌ 安全测试失败：不应该允许申请未验证域名的证书")
                return False
            except Exception as e:
                if "CSR validation failed" in str(e) or "not in the order identifiers" in str(e):
                    print("✅ 安全测试通过：服务端正确拒绝了恶意CSR")
                    print(f"拒绝原因: {e}")
                    return True
                else:
                    print(f"❌ 意外的错误: {e}")
                    return False
        else:
            print("❌ 订单状态不是ready")
            return False
            
    except Exception as e:
        print(f"❌ 测试失败: {e}")
        return False

def test_security_valid_csr():
    """测试正常的CSR应该通过"""
    print("\n🔒 测试正常CSR验证")
    print("=" * 60)
    print("场景2：验证aa.com，申请aa.com的证书")
    print("期望：应该成功")
    
    try:
        # 生成密钥对
        private_key, n_b64, e_b64 = generate_keypair()
        
        # 创建账户
        account_data, account_url = create_account(private_key, n_b64, e_b64)
        
        # 创建只包含aa.com的订单
        identifiers = [
            {"type": "dns", "value": "aa.com"}
        ]
        
        order_data, order_url = create_order(private_key, account_url, identifiers)
        
        # 获取授权并验证aa.com
        authz_urls = order_data.get('authorizations', [])
        
        for authz_url in authz_urls:
            authz_data = get_authorization(private_key, account_url, authz_url)
            challenges = authz_data.get('challenges', [])
            
            if challenges:
                challenge = challenges[0]
                validate_challenge(private_key, account_url, challenge.get('url'))
        
        # 等待订单状态变为ready
        time.sleep(2)
        order_data = get_order(private_key, account_url, order_url)
        
        if order_data.get('status') == 'ready':
            # 为aa.com生成正确的CSR
            valid_csr = generate_csr_for_domain(["aa.com"])
            finalize_url = order_data.get('finalize')
            
            try:
                result = finalize_order(private_key, account_url, finalize_url, valid_csr)
                print("✅ 正常CSR测试通过：服务端正确接受了有效CSR")
                return True
            except Exception as e:
                print(f"❌ 正常CSR被拒绝: {e}")
                return False
        else:
            print("❌ 订单状态不是ready")
            return False
            
    except Exception as e:
        print(f"❌ 测试失败: {e}")
        return False

def main():
    print("🔒 ACME CSR验证安全性测试")
    print("验证用户不能验证一个域名但申请另一个域名的证书")
    print()
    
    # 测试1：恶意CSR应该被拒绝
    test1_passed = test_security_csr_validation()
    
    # 测试2：正常CSR应该被接受
    test2_passed = test_security_valid_csr()
    
    print("\n" + "=" * 60)
    print("📊 安全测试总结")
    print("=" * 60)
    
    if test1_passed and test2_passed:
        print("✅ 所有安全测试通过！")
        print("✅ 恶意CSR被正确拒绝")
        print("✅ 正常CSR被正确接受")
        return 0
    else:
        print("❌ 安全测试失败")
        if not test1_passed:
            print("❌ 恶意CSR未被正确拒绝")
        if not test2_passed:
            print("❌ 正常CSR未被正确接受")
        return 1

if __name__ == "__main__":
    exit(main())