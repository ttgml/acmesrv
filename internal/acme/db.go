package acme

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Database 封装SQLite3数据库操作
type Database struct {
	DB            *sql.DB
	isNewDatabase bool
}

// NewDatabase 创建并初始化数据库连接
func NewDatabase(dbPath string) (*Database, error) {
	var db *sql.DB
	var err error
	var isNewDatabase bool

	// 检查数据库文件是否存在
	if _, statErr := os.Stat(dbPath); os.IsNotExist(statErr) {
		isNewDatabase = true
	}

	// 连接到文件数据库（开启 WAL、忙等待与外键约束）
	dsn := "file:" + dbPath + "?_busy_timeout=5000&_journal_mode=WAL&_foreign_keys=on"
	db, err = sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %v", err)
	}

	// 验证数据库连接
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %v", err)
	}

	// 初始化数据库表
	database := &Database{DB: db, isNewDatabase: isNewDatabase}
	if err := database.initTables(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize tables: %v", err)
	}

	return database, nil
}

// initTables 初始化数据库表结构
func (db *Database) initTables() error {
	// 创建accounts表
	accountsTable := `
	CREATE TABLE IF NOT EXISTS accounts (
		id TEXT PRIMARY KEY,
		key BLOB NOT NULL,
		contact TEXT,
		status TEXT NOT NULL,
		created_at TEXT NOT NULL
	);
	`

	// 创建orders表
	ordersTable := `
	CREATE TABLE IF NOT EXISTS orders (
		id TEXT PRIMARY KEY,
		account_id TEXT NOT NULL,
		status TEXT NOT NULL,
		identifiers TEXT NOT NULL,
		not_before TEXT,
		not_after TEXT,
		cert_url TEXT,
		expires TEXT,
		FOREIGN KEY (account_id) REFERENCES accounts(id)
	);
	`

	// 创建challenges表
	challengesTable := `
	CREATE TABLE IF NOT EXISTS challenges (
		id TEXT PRIMARY KEY,
		order_id TEXT NOT NULL,
		type TEXT NOT NULL,
		token TEXT NOT NULL,
		status TEXT NOT NULL,
		validated_at TEXT,
		key_authorization TEXT,
		identifier_index INTEGER DEFAULT 0,
		error TEXT,
		FOREIGN KEY (order_id) REFERENCES orders(id)
	);
	`

	// 创建authorizations表
	authorizationsTable := `
	CREATE TABLE IF NOT EXISTS authorizations (
		id TEXT PRIMARY KEY,
		order_id TEXT NOT NULL,
		identifier TEXT NOT NULL,
		status TEXT NOT NULL,
		expires TEXT NOT NULL,
		wildcard INTEGER DEFAULT 0,
		FOREIGN KEY (order_id) REFERENCES orders(id)
	);
	`

	// 创建certificates表 - 存储签发的证书
	certificatesTable := `
	CREATE TABLE IF NOT EXISTS certificates (
		id TEXT PRIMARY KEY,
		order_id TEXT NOT NULL,
		certificate_pem BLOB NOT NULL,
		private_key_pem BLOB,
		serial_number TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'valid',
		revoked_at TEXT,
		revocation_reason INTEGER,
		created_at TEXT NOT NULL,
		FOREIGN KEY (order_id) REFERENCES orders(id)
	);
	`

	// 执行表创建语句
	if _, err := db.DB.Exec(accountsTable); err != nil {
		return fmt.Errorf("failed to create accounts table: %v", err)
	}

	if _, err := db.DB.Exec(ordersTable); err != nil {
		return fmt.Errorf("failed to create orders table: %v", err)
	}

	if _, err := db.DB.Exec(challengesTable); err != nil {
		return fmt.Errorf("failed to create challenges table: %v", err)
	}

	if _, err := db.DB.Exec(authorizationsTable); err != nil {
		return fmt.Errorf("failed to create authorizations table: %v", err)
	}

	if _, err := db.DB.Exec(certificatesTable); err != nil {
		return fmt.Errorf("failed to create certificates table: %v", err)
	}

	// Migration for databases created before orders.expires existed. The error is
	// ignored when the column is already present.
	if _, err := db.DB.Exec(`ALTER TABLE orders ADD COLUMN expires TEXT`); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("failed to migrate orders.expires column: %v", err)
	}

	return nil
}

// IsNewDatabase 返回是否是新创建的数据库
func (db *Database) IsNewDatabase() bool {
	return db.isNewDatabase
}

// Certificate represents a stored certificate
type Certificate struct {
	ID               string     `json:"id"`
	OrderID          string     `json:"order_id"`
	CertificatePEM   []byte     `json:"certificate_pem"`
	PrivateKeyPEM    []byte     `json:"private_key_pem,omitempty"`
	SerialNumber     string     `json:"serial_number"`
	Status           string     `json:"status"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevocationReason *int       `json:"revocation_reason,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// SaveCertificate saves a certificate to the database
func (db *Database) SaveCertificate(cert *Certificate) error {
	sql := `
	INSERT INTO certificates (id, order_id, certificate_pem, private_key_pem, serial_number, status, revoked_at, revocation_reason, created_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	certificate_pem = excluded.certificate_pem,
	private_key_pem = excluded.private_key_pem,
	serial_number = excluded.serial_number,
	status = excluded.status,
	revoked_at = excluded.revoked_at,
	revocation_reason = excluded.revocation_reason
	`

	var revokedAt *string
	if cert.RevokedAt != nil {
		ra := cert.RevokedAt.Format(time.RFC3339)
		revokedAt = &ra
	}

	_, err := db.DB.Exec(sql, cert.ID, cert.OrderID, cert.CertificatePEM, cert.PrivateKeyPEM, cert.SerialNumber, cert.Status, revokedAt, cert.RevocationReason, cert.CreatedAt.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("failed to save certificate: %v", err)
	}

	return nil
}

// GetCertificateByID gets a certificate by its ID
func (db *Database) GetCertificateByID(id string) (*Certificate, error) {
	row := db.DB.QueryRow("SELECT id, order_id, certificate_pem, private_key_pem, serial_number, status, revoked_at, revocation_reason, created_at FROM certificates WHERE id = ?", id)

	cert := &Certificate{}
	var createdAt string
	var revokedAt sql.NullString
	var revocationReason sql.NullInt64

	if err := row.Scan(&cert.ID, &cert.OrderID, &cert.CertificatePEM, &cert.PrivateKeyPEM, &cert.SerialNumber, &cert.Status, &revokedAt, &revocationReason, &createdAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("certificate not found")
		}
		return nil, fmt.Errorf("failed to get certificate: %v", err)
	}

	// Parse created_at timestamp
	var parseErr error
	cert.CreatedAt, parseErr = time.Parse(time.RFC3339, createdAt)
	if parseErr != nil {
		return nil, fmt.Errorf("failed to parse created_at: %v", parseErr)
	}

	// Parse revoked_at timestamp if present
	if revokedAt.Valid {
		revokedAtTime, err := time.Parse(time.RFC3339, revokedAt.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse revoked_at: %v", err)
		}
		cert.RevokedAt = &revokedAtTime
	}

	// Parse revocation reason if present
	if revocationReason.Valid {
		reason := int(revocationReason.Int64)
		cert.RevocationReason = &reason
	}

	return cert, nil
}

// GetCertificateByOrderID gets a certificate by order ID
func (db *Database) GetCertificateByOrderID(orderID string) (*Certificate, error) {
	row := db.DB.QueryRow("SELECT id, order_id, certificate_pem, private_key_pem, serial_number, status, revoked_at, revocation_reason, created_at FROM certificates WHERE order_id = ?", orderID)

	cert := &Certificate{}
	var createdAt string
	var revokedAt sql.NullString
	var revocationReason sql.NullInt64

	if err := row.Scan(&cert.ID, &cert.OrderID, &cert.CertificatePEM, &cert.PrivateKeyPEM, &cert.SerialNumber, &cert.Status, &revokedAt, &revocationReason, &createdAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("certificate not found")
		}
		return nil, fmt.Errorf("failed to get certificate: %v", err)
	}

	// Parse created_at timestamp
	var parseErr error
	cert.CreatedAt, parseErr = time.Parse(time.RFC3339, createdAt)
	if parseErr != nil {
		return nil, fmt.Errorf("failed to parse created_at: %v", parseErr)
	}

	// Parse revoked_at timestamp if present
	if revokedAt.Valid {
		revokedAtTime, err := time.Parse(time.RFC3339, revokedAt.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse revoked_at: %v", err)
		}
		cert.RevokedAt = &revokedAtTime
	}

	// Parse revocation reason if present
	if revocationReason.Valid {
		reason := int(revocationReason.Int64)
		cert.RevocationReason = &reason
	}

	return cert, nil
}

// GetOrdersByAccountID gets all orders for an account
func (db *Database) GetOrdersByAccountID(accountID string) ([]*Order, error) {
	rows, err := db.DB.Query("SELECT id, account_id, status, identifiers, not_before, not_after, cert_url FROM orders WHERE account_id = ?", accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to query orders: %v", err)
	}
	defer rows.Close()

	var orders []*Order
	for rows.Next() {
		order := &Order{}
		var identifiersJSON string

		if err := rows.Scan(&order.ID, &order.AccountID, &order.Status, &identifiersJSON, &order.NotBefore, &order.NotAfter, &order.CertURL); err != nil {
			return nil, fmt.Errorf("failed to scan order row: %v", err)
		}

		// Parse identifiers JSON
		if err := json.Unmarshal([]byte(identifiersJSON), &order.Identifiers); err != nil {
			return nil, fmt.Errorf("failed to parse identifiers: %v", err)
		}

		orders = append(orders, order)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating orders: %v", err)
	}

	return orders, nil
}

// SaveAccount 保存账户到数据库
func (db *Database) SaveAccount(account *Account) error {
	// 将contact数组转换为JSON字符串
	contactJSON, err := json.Marshal(account.Contact)
	if err != nil {
		return fmt.Errorf("failed to marshal contact: %v", err)
	}

	// 插入或更新账户
	sql := `
	INSERT INTO accounts (id, key, contact, status, created_at)
	VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	key = excluded.key,
	contact = excluded.contact,
	status = excluded.status
	`

	_, err = db.DB.Exec(sql, account.ID, account.Key, contactJSON, account.Status, account.CreatedAt)
	if err != nil {
		return fmt.Errorf("failed to save account: %v", err)
	}

	return nil
}

// GetAccountByID 从数据库获取账户
func (db *Database) GetAccountByID(id string) (*Account, error) {
	row := db.DB.QueryRow("SELECT id, key, contact, status, created_at FROM accounts WHERE id = ?", id)

	account := &Account{}
	var contactJSON string

	if err := row.Scan(&account.ID, &account.Key, &contactJSON, &account.Status, &account.CreatedAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("account not found")
		}
		return nil, fmt.Errorf("failed to get account: %v", err)
	}

	// 解析contact JSON字符串
	if err := json.Unmarshal([]byte(contactJSON), &account.Contact); err != nil {
		return nil, fmt.Errorf("failed to unmarshal contact: %v", err)
	}

	return account, nil
}

// SaveOrder 保存订单到数据库
func (db *Database) SaveOrder(order *Order) error {
	// 将identifiers数组转换为JSON字符串
	identifiersJSON, err := json.Marshal(order.Identifiers)
	if err != nil {
		return fmt.Errorf("failed to marshal identifiers: %v", err)
	}

	// 插入或更新订单
	sql := `
	INSERT INTO orders (id, account_id, status, identifiers, not_before, not_after, cert_url, expires)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	account_id = excluded.account_id,
	status = excluded.status,
	identifiers = excluded.identifiers,
	not_before = excluded.not_before,
	not_after = excluded.not_after,
	cert_url = excluded.cert_url,
	expires = excluded.expires
	`

	var expires *string
	if !order.Expires.IsZero() {
		e := order.Expires.Format(time.RFC3339)
		expires = &e
	}

	_, err = db.DB.Exec(sql, order.ID, order.AccountID, order.Status, identifiersJSON, order.NotBefore, order.NotAfter, order.CertURL, expires)
	if err != nil {
		return fmt.Errorf("failed to save order: %v", err)
	}

	return nil
}

// GetOrderByID 从数据库获取订单
func (db *Database) GetOrderByID(id string) (*Order, error) {
	row := db.DB.QueryRow("SELECT id, account_id, status, identifiers, not_before, not_after, cert_url, expires FROM orders WHERE id = ?", id)

	order := &Order{}
	var identifiersJSON string
	var expires sql.NullString

	if err := row.Scan(&order.ID, &order.AccountID, &order.Status, &identifiersJSON, &order.NotBefore, &order.NotAfter, &order.CertURL, &expires); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("order not found")
		}
		return nil, fmt.Errorf("failed to get order: %v", err)
	}

	// 解析identifiers JSON字符串
	if err := json.Unmarshal([]byte(identifiersJSON), &order.Identifiers); err != nil {
		return nil, fmt.Errorf("failed to unmarshal identifiers: %v", err)
	}

	if expires.Valid {
		if t, err := time.Parse(time.RFC3339, expires.String); err == nil {
			order.Expires = t
		}
	}

	return order, nil
}

// SaveChallenge 保存挑战到数据库
func (db *Database) SaveChallenge(challenge *Challenge) error {
	var errorJSON []byte
	var err error
	if challenge.Error != nil {
		errorJSON, err = json.Marshal(challenge.Error)
		if err != nil {
			return fmt.Errorf("failed to marshal error: %v", err)
		}
	}

	sql := `
	INSERT INTO challenges (id, order_id, type, token, status, validated_at, key_authorization, identifier_index, error)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	order_id = excluded.order_id,
	type = excluded.type,
	token = excluded.token,
	status = excluded.status,
	validated_at = excluded.validated_at,
	key_authorization = excluded.key_authorization,
	identifier_index = excluded.identifier_index,
	error = excluded.error
	`

	_, err = db.DB.Exec(sql, challenge.ID, challenge.OrderID, challenge.Type, challenge.Token, challenge.Status, challenge.ValidatedAt, challenge.KeyAuthorization, challenge.IdentifierIndex, errorJSON)
	if err != nil {
		return fmt.Errorf("failed to save challenge: %v", err)
	}

	return nil
}

// GetChallengeByID 从数据库获取挑战
func (db *Database) GetChallengeByID(id string) (*Challenge, error) {
	row := db.DB.QueryRow("SELECT id, order_id, type, token, status, validated_at, key_authorization, identifier_index, error FROM challenges WHERE id = ?", id)

	challenge := &Challenge{}
	var errorJSON sql.NullString

	if err := row.Scan(&challenge.ID, &challenge.OrderID, &challenge.Type, &challenge.Token, &challenge.Status, &challenge.ValidatedAt, &challenge.KeyAuthorization, &challenge.IdentifierIndex, &errorJSON); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("challenge not found")
		}
		return nil, fmt.Errorf("failed to get challenge: %v", err)
	}

	if errorJSON.Valid {
		if err := json.Unmarshal([]byte(errorJSON.String), &challenge.Error); err != nil {
			return nil, fmt.Errorf("failed to unmarshal error: %v", err)
		}
	}

	return challenge, nil
}

// GetChallengesByOrderID 根据订单ID获取所有挑战
func (db *Database) GetChallengesByOrderID(orderID string) ([]*Challenge, error) {
	rows, err := db.DB.Query("SELECT id, order_id, type, token, status, validated_at, key_authorization, identifier_index FROM challenges WHERE order_id = ?", orderID)
	if err != nil {
		return nil, fmt.Errorf("failed to query challenges: %v", err)
	}
	defer rows.Close()

	var challenges []*Challenge
	for rows.Next() {
		challenge := &Challenge{}
		if err := rows.Scan(&challenge.ID, &challenge.OrderID, &challenge.Type, &challenge.Token, &challenge.Status, &challenge.ValidatedAt, &challenge.KeyAuthorization, &challenge.IdentifierIndex); err != nil {
			return nil, fmt.Errorf("failed to scan challenge: %v", err)
		}
		challenges = append(challenges, challenge)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating challenges: %v", err)
	}

	return challenges, nil
}

// GetChallengeByToken 根据token获取挑战
func (db *Database) GetChallengeByToken(token string) (*Challenge, error) {
	row := db.DB.QueryRow("SELECT id, order_id, type, token, status, validated_at, key_authorization, identifier_index FROM challenges WHERE token = ?", token)

	challenge := &Challenge{}

	if err := row.Scan(&challenge.ID, &challenge.OrderID, &challenge.Type, &challenge.Token, &challenge.Status, &challenge.ValidatedAt, &challenge.KeyAuthorization, &challenge.IdentifierIndex); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("challenge not found")
		}
		return nil, fmt.Errorf("failed to get challenge: %v", err)
	}

	return challenge, nil
}

// RevokeCertificate marks a certificate as revoked in the database
func (db *Database) RevokeCertificate(serialNumber string, reason int) error {
	now := time.Now()
	sql := `
	UPDATE certificates 
	SET status = 'revoked', revoked_at = ?, revocation_reason = ?
	WHERE serial_number = ? AND status = 'valid'
	`

	result, err := db.DB.Exec(sql, now.Format(time.RFC3339), reason, serialNumber)
	if err != nil {
		return fmt.Errorf("failed to revoke certificate: %v", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to check rows affected: %v", err)
	}

	if rowsAffected == 0 {
		return errors.New("certificate not found or already revoked")
	}

	return nil
}

// GetRevokedCertificates returns all revoked certificates
func (db *Database) GetRevokedCertificates() ([]*Certificate, error) {
	rows, err := db.DB.Query(`
		SELECT id, order_id, certificate_pem, private_key_pem, serial_number, status, revoked_at, revocation_reason, created_at 
		FROM certificates 
		WHERE status = 'revoked'
		ORDER BY revoked_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query revoked certificates: %v", err)
	}
	defer rows.Close()

	var certificates []*Certificate
	for rows.Next() {
		cert := &Certificate{}
		var createdAt string
		var revokedAt sql.NullString
		var revocationReason sql.NullInt64

		if err := rows.Scan(&cert.ID, &cert.OrderID, &cert.CertificatePEM, &cert.PrivateKeyPEM, &cert.SerialNumber, &cert.Status, &revokedAt, &revocationReason, &createdAt); err != nil {
			return nil, fmt.Errorf("failed to scan certificate: %v", err)
		}

		// Parse created_at timestamp
		cert.CreatedAt, err = time.Parse(time.RFC3339, createdAt)
		if err != nil {
			return nil, fmt.Errorf("failed to parse created_at: %v", err)
		}

		// Parse revoked_at timestamp (should always be present for revoked certs)
		if revokedAt.Valid {
			revokedAtTime, err := time.Parse(time.RFC3339, revokedAt.String)
			if err != nil {
				return nil, fmt.Errorf("failed to parse revoked_at: %v", err)
			}
			cert.RevokedAt = &revokedAtTime
		}

		// Parse revocation reason
		if revocationReason.Valid {
			reason := int(revocationReason.Int64)
			cert.RevocationReason = &reason
		}

		certificates = append(certificates, cert)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating certificates: %v", err)
	}

	return certificates, nil
}

// GetCertificateBySerialNumber gets a certificate by its serial number
func (db *Database) GetCertificateBySerialNumber(serialNumber string) (*Certificate, error) {
	row := db.DB.QueryRow(`
		SELECT id, order_id, certificate_pem, private_key_pem, serial_number, status, revoked_at, revocation_reason, created_at 
		FROM certificates 
		WHERE serial_number = ?
	`, serialNumber)

	cert := &Certificate{}
	var createdAt string
	var revokedAt sql.NullString
	var revocationReason sql.NullInt64

	if err := row.Scan(&cert.ID, &cert.OrderID, &cert.CertificatePEM, &cert.PrivateKeyPEM, &cert.SerialNumber, &cert.Status, &revokedAt, &revocationReason, &createdAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("certificate not found")
		}
		return nil, fmt.Errorf("failed to get certificate: %v", err)
	}

	// Parse created_at timestamp
	var parseErr error
	cert.CreatedAt, parseErr = time.Parse(time.RFC3339, createdAt)
	if parseErr != nil {
		return nil, fmt.Errorf("failed to parse created_at: %v", parseErr)
	}

	// Parse revoked_at timestamp if present
	if revokedAt.Valid {
		revokedAtTime, err := time.Parse(time.RFC3339, revokedAt.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse revoked_at: %v", err)
		}
		cert.RevokedAt = &revokedAtTime
	}

	// Parse revocation reason if present
	if revocationReason.Valid {
		reason := int(revocationReason.Int64)
		cert.RevocationReason = &reason
	}

	return cert, nil
}

// SaveAuthorization saves an authorization to the database
func (db *Database) SaveAuthorization(authz *Authorization) error {
	identifierJSON, err := json.Marshal(authz.Identifier)
	if err != nil {
		return fmt.Errorf("failed to marshal identifier: %v", err)
	}

	wildcard := 0
	if authz.Wildcard {
		wildcard = 1
	}

	sql := `
	INSERT INTO authorizations (id, order_id, identifier, status, expires, wildcard)
	VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
	order_id = excluded.order_id,
	identifier = excluded.identifier,
	status = excluded.status,
	expires = excluded.expires,
	wildcard = excluded.wildcard
	`

	_, err = db.DB.Exec(sql, authz.ID, authz.OrderID, identifierJSON, authz.Status, authz.Expires, wildcard)
	if err != nil {
		return fmt.Errorf("failed to save authorization: %v", err)
	}

	return nil
}

// GetAuthorizationByID gets an authorization by its ID
func (db *Database) GetAuthorizationByID(id string) (*Authorization, error) {
	row := db.DB.QueryRow("SELECT id, order_id, identifier, status, expires, wildcard FROM authorizations WHERE id = ?", id)

	authz := &Authorization{}
	var identifierJSON string
	var wildcard int

	if err := row.Scan(&authz.ID, &authz.OrderID, &identifierJSON, &authz.Status, &authz.Expires, &wildcard); err != nil {
		if err == sql.ErrNoRows {
			return nil, errors.New("authorization not found")
		}
		return nil, fmt.Errorf("failed to get authorization: %v", err)
	}

	if err := json.Unmarshal([]byte(identifierJSON), &authz.Identifier); err != nil {
		return nil, fmt.Errorf("failed to unmarshal identifier: %v", err)
	}

	authz.Wildcard = wildcard == 1

	return authz, nil
}

// GetAuthorizationsByOrderID gets all authorizations for an order
func (db *Database) GetAuthorizationsByOrderID(orderID string) ([]*Authorization, error) {
	rows, err := db.DB.Query("SELECT id, order_id, identifier, status, expires, wildcard FROM authorizations WHERE order_id = ?", orderID)
	if err != nil {
		return nil, fmt.Errorf("failed to query authorizations: %v", err)
	}
	defer rows.Close()

	var authorizations []*Authorization
	for rows.Next() {
		authz := &Authorization{}
		var identifierJSON string
		var wildcard int

		if err := rows.Scan(&authz.ID, &authz.OrderID, &identifierJSON, &authz.Status, &authz.Expires, &wildcard); err != nil {
			return nil, fmt.Errorf("failed to scan authorization row: %v", err)
		}

		if err := json.Unmarshal([]byte(identifierJSON), &authz.Identifier); err != nil {
			return nil, fmt.Errorf("failed to unmarshal identifier: %v", err)
		}

		authz.Wildcard = wildcard == 1
		authorizations = append(authorizations, authz)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating authorizations: %v", err)
	}

	return authorizations, nil
}

// UpdateAuthorizationStatus updates the status of an authorization
func (db *Database) UpdateAuthorizationStatus(id string, status string) error {
	sql := `UPDATE authorizations SET status = ? WHERE id = ?`
	_, err := db.DB.Exec(sql, status, id)
	if err != nil {
		return fmt.Errorf("failed to update authorization status: %v", err)
	}
	return nil
}

// Close 关闭数据库连接
func (db *Database) Close() error {
	if db.DB != nil {
		return db.DB.Close()
	}
	return nil
}
