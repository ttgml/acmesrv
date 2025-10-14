#!/usr/bin/env python3
"""
ACME测试工具模块
提供通用的ACME测试功能，包括密钥生成、JWS签名、账户创建等
"""

import json
import base64
import requests
import os
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

# 默认服务器URL
DEFAULT_BASE_URL = os.environ.get('ACME_SERVER_URL', 'http://localhost:8080')

def generate_keypair():
    """生成RSA密钥对"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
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
    protected_json = json.dumps(protected_header, separators=(',', ':')).encode('utf-8')
    protected_b64 = base64.urlsafe_b64encode(protected_json).decode('utf-8').rstrip('=')
    
    # 编码载荷
    if isinstance(payload, str) and payload == "":
        payload_b64 = ""
    else:
        payload_json = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        payload_b64 = base64.urlsafe_b64encode(payload_json).decode('utf-8').rstrip('=')
    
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

def get_nonce():
    """获取新的nonce"""
    nonce_response = requests.get(f"{DEFAULT_BASE_URL}/new-nonce")
    if nonce_response.status_code != 204:
        raise Exception(f"获取nonce失败: {nonce_response.status_code}")
    return nonce_response.headers.get('Replay-Nonce')

def create_account(private_key, n_b64, e_b64, contact="test@example.com"):
    """创建ACME账户"""
    nonce = get_nonce()
    
    account_payload = {
        "contact": [f"mailto:{contact}"],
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
    
    return response.json(), response.headers.get('Location')

def create_order(private_key, account_url, identifiers):
    """创建订单"""
    nonce = get_nonce()
    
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
    nonce = get_nonce()
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": authz_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        authz_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取授权失败: {response.status_code} - {response.text}")
    
    return response.json()

def validate_challenge(private_key, account_url, challenge_url):
    """验证挑战"""
    nonce = get_nonce()
    
    challenge_payload = {}
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": challenge_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, challenge_payload, protected_header)
    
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
    nonce = get_nonce()
    
    protected_header = {
        "alg": "RS256",
        "kid": account_url,
        "url": order_url,
        "nonce": nonce
    }
    
    jws = create_jws(private_key, "", protected_header)
    
    response = requests.post(
        order_url,
        headers={'Content-Type': 'application/jose+json'},
        data=json.dumps(jws)
    )
    
    if response.status_code != 200:
        raise Exception(f"获取订单失败: {response.status_code} - {response.text}")
    
    return response.json()

def finalize_order(private_key, account_url, finalize_url, csr):
    """完成订单"""
    nonce = get_nonce()
    
    finalize_payload = {
        "csr": csr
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

def wait_for_order_status(private_key, account_url, order_url, expected_status, max_wait=60):
    """等待订单达到指定状态"""
    start_time = time.time()
    
    while time.time() - start_time < max_wait:
        order_data = get_order(private_key, account_url, order_url)
        current_status = order_data.get('status')
        
        if current_status == expected_status:
            return order_data
        elif current_status == 'invalid':
            raise Exception("订单状态变为invalid")
        
        time.sleep(2)
    
    raise Exception(f"等待订单状态超时，期望: {expected_status}, 当前: {current_status}")

def wait_for_challenge_status(private_key, account_url, challenge_url, expected_status, max_wait=60):
    """等待挑战达到指定状态"""
    start_time = time.time()
    
    while time.time() - start_time < max_wait:
        challenge_data = validate_challenge(private_key, account_url, challenge_url)
        current_status = challenge_data.get('status')
        
        if current_status == expected_status:
            return challenge_data
        elif current_status == 'invalid':
            raise Exception("挑战状态变为invalid")
        
        time.sleep(2)
    
    raise Exception(f"等待挑战状态超时，期望: {expected_status}, 当前: {current_status}")

def check_service_health():
    """检查服务健康状态"""
    try:
        dir_response = requests.get(f"{DEFAULT_BASE_URL}/directory", timeout=5)
        if dir_response.status_code != 200:
            return False, f"目录服务返回状态码: {dir_response.status_code}"
        return True, "服务正常"
    except requests.exceptions.RequestException as e:
        return False, f"连接服务失败: {e}"

if __name__ == "__main__":
    print("ACME测试工具模块")
    print("这个模块提供了通用的ACME测试功能，不应直接运行")
    print("请在测试文件中导入使用: from acme_test_utils import *")