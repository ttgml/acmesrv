# ACMESrv - ACME协议服务器

ACMESrv是一个用Go语言实现的ACME（Automatic Certificate Management Environment）协议服务器，用于自动化证书颁发和管理。

## 功能特性

- ✅ 完整的ACME协议支持
- ✅ 自动证书颁发和管理
- ✅ SQLite3数据库存储
- ✅ 支持HTTP-01和DNS-01验证（可配置跳过）

## 快速开始

### 使用Docker

```bash
# 构建镜像
docker build -t acmesrv .

# 运行容器（自动生成CA证书）
docker run -d -p 8080:8080 -v acme-data:/app/data --name acmesrv acmesrv

# 或者使用自定义CA证书
docker run -d -p 8080:8080 -v /path/to/ca:/app/data --name acmesrv acmesrv server \
  --ca /app/data/ca.pem --key /app/data/ca.key

# 使用自定义端口
PORT=9000
docker run -d -p ${PORT}:${PORT} -e DEFAULT_PORT=${PORT} -v acme-data:/app/data --name acmesrv acmesrv server --port ${PORT}
```

### 本地运行

```bash
# 安装依赖
go mod download

# 构建
go build -o acmesrv main.go

# 运行服务器（需要CA证书）
./acmesrv server --ca /path/to/ca.pem --key /path/to/ca.key

# 生成测试CA证书（仅用于测试）
openssl genrsa -out ca.key 4096
openssl req -new -x509 -key ca.key -sha256 -out ca.pem -days 3650 -subj "/C=US/ST=State/L=City/O=ACME Server/CN=ACME CA"
```

## 命令行参数

### 必需参数
- `--ca`: CA证书路径
- `--key`: CA私钥路径

### 可选参数
- `--host`: 监听地址（默认：0.0.0.0）
- `--port`: 监听端口（默认：8080）
- `--db-path`: 数据库路径（默认：./acme.db）
- `--skip-http01`: 跳过HTTP-01验证
- `--skip-dns01`: 跳过DNS-01验证
- `--days`: 证书有效期天数（默认：90）
- `--debug`: 启用调试模式

### 环境变量
- `ACME_SERVER_URL`: 测试用的服务器URL（默认：http://localhost:8080）

## 许可证

[MIT License](LICENSE)