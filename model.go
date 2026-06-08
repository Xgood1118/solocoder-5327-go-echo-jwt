package main

import (
	"sync"
	"time"
)

type UserStatus string

const (
	StatusPending  UserStatus = "pending"
	StatusActive   UserStatus = "active"
	StatusLocked   UserStatus = "locked"
	StatusDisabled UserStatus = "disabled"
	StatusDeleted  UserStatus = "deleted"
)

type Role string

const (
	RoleSuperAdmin   Role = "super_admin"
	RoleAdmin        Role = "admin"
	RoleTenantAdmin  Role = "tenant_admin"
	RoleTeamLead     Role = "team_lead"
	RoleUser         Role = "user"
	RoleAuditor      Role = "auditor"
	RoleServiceAccount Role = "service_account"
	RoleGuest        Role = "guest"
)

type User struct {
	ID                   string     `json:"id"`
	Username             string     `json:"username"`
	Email                string     `json:"email"`
	PasswordHash         string     `json:"-"`
	Roles                []Role     `json:"roles"`
	Status               UserStatus `json:"status"`
	TenantID             string     `json:"tenant_id"`
	TeamID               string     `json:"team_id"`
	TokenVersion         int        `json:"-"`
	LastLoginAt          *time.Time `json:"last_login_at"`
	LastPasswordChangeAt *time.Time `json:"last_password_change_at"`
	PasswordExpiresAt    *time.Time `json:"password_expires_at"`
	MFAEnabled           bool       `json:"mfa_enabled"`
	MFAExpiresAt         *time.Time `json:"-"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type Device struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Fingerprint string  `json:"fingerprint"`
	LastSeen  time.Time `json:"last_seen"`
	CreatedAt time.Time `json:"created_at"`
}

type AuditLog struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Success   bool      `json:"success"`
	Reason    string    `json:"reason,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

type LoginAttempt struct {
	Count     int
	LockedAt  *time.Time
	UnlockAt  *time.Time
}

type TokenBlacklistEntry struct {
	Token     string
	ExpiresAt time.Time
	Reason    string
}

type Store struct {
	users            map[string]*User
	usersByUsername  map[string]*User
	usersByEmail     map[string]*User
	devices          map[string]*Device
	devicesByUser    map[string][]*Device
	auditLogs        []*AuditLog
	loginAttempts    map[string]*LoginAttempt
	accessBlacklist  map[string]*TokenBlacklistEntry
	refreshBlacklist map[string]*TokenBlacklistEntry
	mu               sync.RWMutex
	auditCh          chan *AuditLog
}

var store *Store

func NewStore() *Store {
	s := &Store{
		users:            make(map[string]*User),
		usersByUsername:  make(map[string]*User),
		usersByEmail:     make(map[string]*User),
		devices:          make(map[string]*Device),
		devicesByUser:    make(map[string][]*Device),
		auditLogs:        make([]*AuditLog, 0),
		loginAttempts:    make(map[string]*LoginAttempt),
		accessBlacklist:  make(map[string]*TokenBlacklistEntry),
		refreshBlacklist: make(map[string]*TokenBlacklistEntry),
		auditCh:          make(chan *AuditLog, 1000),
	}
	go s.processAuditLogs()
	return s
}

func (s *Store) processAuditLogs() {
	for log := range s.auditCh {
		s.mu.Lock()
		s.auditLogs = append(s.auditLogs, log)
		s.mu.Unlock()
	}
}

func (s *Store) AddAuditLog(log *AuditLog) {
	s.auditCh <- log
}

func (s *Store) CreateUser(user *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.usersByUsername[user.Username]; exists {
		return ErrUserExists
	}
	if _, exists := s.usersByEmail[user.Email]; exists {
		return ErrEmailExists
	}

	s.users[user.ID] = user
	s.usersByUsername[user.Username] = user
	s.usersByEmail[user.Email] = user
	return nil
}

func (s *Store) GetUserByID(id string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	user, exists := s.users[id]
	return user, exists
}

func (s *Store) GetUserByUsername(username string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	user, exists := s.usersByUsername[username]
	return user, exists
}

func (s *Store) GetUserByEmail(email string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	user, exists := s.usersByEmail[email]
	return user, exists
}

func (s *Store) ListUsers() []*User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		users = append(users, u)
	}
	return users
}

func (s *Store) UpdateUser(user *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.users[user.ID]; !exists {
		return ErrUserNotFound
	}

	oldUser := s.users[user.ID]
	if oldUser.Username != user.Username {
		delete(s.usersByUsername, oldUser.Username)
		s.usersByUsername[user.Username] = user
	}
	if oldUser.Email != user.Email {
		delete(s.usersByEmail, oldUser.Email)
		s.usersByEmail[user.Email] = user
	}

	user.UpdatedAt = time.Now()
	s.users[user.ID] = user
	return nil
}

func (s *Store) DeleteUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	user, exists := s.users[id]
	if !exists {
		return ErrUserNotFound
	}

	delete(s.users, id)
	delete(s.usersByUsername, user.Username)
	delete(s.usersByEmail, user.Email)
	delete(s.devicesByUser, id)

	return nil
}

func (s *Store) AddDevice(device *Device) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.devices[device.ID] = device
	s.devicesByUser[device.UserID] = append(s.devicesByUser[device.UserID], device)
}

func (s *Store) GetDevice(id string) (*Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	device, exists := s.devices[id]
	return device, exists
}

func (s *Store) GetUserDevices(userID string) []*Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	devices := make([]*Device, len(s.devicesByUser[userID]))
	copy(devices, s.devicesByUser[userID])
	return devices
}

func (s *Store) RemoveDevice(deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	device, exists := s.devices[deviceID]
	if !exists {
		return
	}

	delete(s.devices, deviceID)

	devices := s.devicesByUser[device.UserID]
	for i, d := range devices {
		if d.ID == deviceID {
			s.devicesByUser[device.UserID] = append(devices[:i], devices[i+1:]...)
			break
		}
	}
}

func (s *Store) RemoveAllUserDevices(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	devices := s.devicesByUser[userID]
	for _, d := range devices {
		delete(s.devices, d.ID)
	}
	delete(s.devicesByUser, userID)
}

func (s *Store) AddToAccessBlacklist(token string, expiresAt time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accessBlacklist[token] = &TokenBlacklistEntry{
		Token:     token,
		ExpiresAt: expiresAt,
		Reason:    reason,
	}
}

func (s *Store) IsAccessBlacklisted(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, exists := s.accessBlacklist[token]
	if !exists {
		return false
	}
	if time.Now().After(entry.ExpiresAt) {
		return false
	}
	return true
}

func (s *Store) AddToRefreshBlacklist(token string, expiresAt time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshBlacklist[token] = &TokenBlacklistEntry{
		Token:     token,
		ExpiresAt: expiresAt,
		Reason:    reason,
	}
}

func (s *Store) IsRefreshBlacklisted(token string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, exists := s.refreshBlacklist[token]
	if !exists {
		return false
	}
	if time.Now().After(entry.ExpiresAt) {
		return false
	}
	return true
}

func (s *Store) CleanupBlacklists() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for token, entry := range s.accessBlacklist {
		if now.After(entry.ExpiresAt) {
			delete(s.accessBlacklist, token)
		}
	}
	for token, entry := range s.refreshBlacklist {
		if now.After(entry.ExpiresAt) {
			delete(s.refreshBlacklist, token)
		}
	}
}

func (s *Store) GetLoginAttempt(username string) *LoginAttempt {
	s.mu.RLock()
	defer s.mu.RUnlock()
	attempt, exists := s.loginAttempts[username]
	if !exists {
		return &LoginAttempt{}
	}
	return attempt
}

func (s *Store) IncrementLoginAttempt(username string) *LoginAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()

	attempt, exists := s.loginAttempts[username]
	if !exists {
		attempt = &LoginAttempt{}
		s.loginAttempts[username] = attempt
	}
	attempt.Count++
	return attempt
}

func (s *Store) LockAccount(username string, duration time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	unlockAt := now.Add(duration)
	s.loginAttempts[username].LockedAt = &now
	s.loginAttempts[username].UnlockAt = &unlockAt
}

func (s *Store) ResetLoginAttempt(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.loginAttempts, username)
}

func (s *Store) IsAccountLocked(username string) (bool, *time.Time) {
	attempt := s.GetLoginAttempt(username)
	if attempt.UnlockAt == nil {
		return false, nil
	}
	if time.Now().Before(*attempt.UnlockAt) {
		return true, attempt.UnlockAt
	}
	s.ResetLoginAttempt(username)
	return false, nil
}

func (s *Store) ListAuditLogs(limit, offset int) []*AuditLog {
	s.mu.RLock()
	defer s.mu.RUnlock()

	start := offset
	end := offset + limit
	if start >= len(s.auditLogs) {
		return []*AuditLog{}
	}
	if end > len(s.auditLogs) {
		end = len(s.auditLogs)
	}
	return s.auditLogs[start:end]
}
