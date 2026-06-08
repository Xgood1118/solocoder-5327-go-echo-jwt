package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	AccessTokenDuration  = 15 * time.Minute
	RefreshTokenDuration = 7 * 24 * time.Hour
	TokenAutoRefreshWindow = 5 * time.Minute
	MaxLoginAttempts    = 5
	LockoutDuration     = 15 * time.Minute
	BcryptCost          = 12
	PasswordMinLength   = 8
)

type CustomClaims struct {
	UserID       string   `json:"user_id"`
	Username     string   `json:"username"`
	Roles        []Role   `json:"roles"`
	TokenType    string   `json:"token_type"`
	DeviceID     string   `json:"device_id"`
	TokenVersion int      `json:"token_version"`
	jwt.RegisteredClaims
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

var jwtSecret []byte

func InitJWT() error {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return fmt.Errorf("JWT_SECRET environment variable is required")
	}
	jwtSecret = []byte(secret)

	if secret == "default-secret-key-change-in-production" {
		fmt.Println("\n⚠️  WARNING: JWT_SECRET is using default value!")
		fmt.Println("   This is ONLY acceptable for development.")
		fmt.Println("   Change JWT_SECRET to a strong random value in production!\n")
	}
	return nil
}

func GenerateTokenPair(user *User, deviceID string) (*TokenPair, error) {
	now := time.Now()
	jti := uuid.New().String()

	accessClaims := &CustomClaims{
		UserID:       user.ID,
		Username:     user.Username,
		Roles:        user.Roles,
		TokenType:    "access",
		DeviceID:     deviceID,
		TokenVersion: user.TokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "jwt-auth-service",
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(AccessTokenDuration)),
			ID:        jti,
		},
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	accessTokenString, err := accessToken.SignedString(jwtSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to sign access token: %w", err)
	}

	refreshJTI := uuid.New().String()
	refreshClaims := &CustomClaims{
		UserID:       user.ID,
		Username:     user.Username,
		Roles:        user.Roles,
		TokenType:    "refresh",
		DeviceID:     deviceID,
		TokenVersion: user.TokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "jwt-auth-service",
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(RefreshTokenDuration)),
			ID:        refreshJTI,
		},
	}

	refreshToken := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaims)
	refreshTokenString, err := refreshToken.SignedString(jwtSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to sign refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  accessTokenString,
		RefreshToken: refreshTokenString,
		ExpiresIn:    int(AccessTokenDuration.Seconds()),
		TokenType:    "Bearer",
	}, nil
}

func ParseToken(tokenString string) (*CustomClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &CustomClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return jwtSecret, nil
	})

	if err != nil {
		return nil, fmt.Errorf("token parse error: %w", err)
	}

	claims, ok := token.Claims.(*CustomClaims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

func ValidateAccessToken(tokenString string) (*CustomClaims, error) {
	claims, err := ParseToken(tokenString)
	if err != nil {
		return nil, err
	}

	if claims.TokenType != "access" {
		return nil, fmt.Errorf("invalid token type: expected access token")
	}

	if store.IsAccessBlacklisted(tokenString) {
		return nil, ErrTokenBlacklisted
	}

	user, exists := store.GetUserByID(claims.UserID)
	if !exists {
		return nil, ErrUserNotFound
	}

	if user.TokenVersion != claims.TokenVersion {
		return nil, ErrTokenRevoked
	}

	return claims, nil
}

func ValidateRefreshToken(tokenString string) (*CustomClaims, error) {
	claims, err := ParseToken(tokenString)
	if err != nil {
		return nil, err
	}

	if claims.TokenType != "refresh" {
		return nil, fmt.Errorf("invalid token type: expected refresh token")
	}

	if store.IsRefreshBlacklisted(tokenString) {
		return nil, ErrTokenBlacklisted
	}

	user, exists := store.GetUserByID(claims.UserID)
	if !exists {
		return nil, ErrUserNotFound
	}

	if user.TokenVersion != claims.TokenVersion {
		return nil, ErrTokenRevoked
	}

	return claims, nil
}

func RefreshTokens(refreshToken string) (*TokenPair, string, error) {
	claims, err := ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, "", err
	}

	user, exists := store.GetUserByID(claims.UserID)
	if !exists {
		return nil, "", ErrUserNotFound
	}

	if user.Status != StatusActive {
		return nil, "", fmt.Errorf("account status: %s", user.Status)
	}

	expTime := claims.ExpiresAt.Time
	store.AddToRefreshBlacklist(refreshToken, expTime, "refresh_token_rotation")

	newPair, err := GenerateTokenPair(user, claims.DeviceID)
	if err != nil {
		return nil, "", err
	}

	return newPair, claims.DeviceID, nil
}

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return string(bytes), nil
}

func CheckPassword(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

func ValidatePasswordStrength(password string) error {
	if len(password) < PasswordMinLength {
		return fmt.Errorf("%w: password must be at least %d characters", WeakPasswordError, PasswordMinLength)
	}

	hasLetter := false
	hasNumber := false
	for _, ch := range password {
		switch {
		case 'a' <= ch && ch <= 'z' || 'A' <= ch && ch <= 'Z':
			hasLetter = true
		case '0' <= ch && ch <= '9':
			hasNumber = true
		}
	}

	if !hasLetter || !hasNumber {
		return fmt.Errorf("%w: password must contain both letters and numbers", WeakPasswordError)
	}

	return nil
}

func GenerateDeviceFingerprint(ip, userAgent string) string {
	h := sha256.New()
	h.Write([]byte(ip + "|" + userAgent))
	return hex.EncodeToString(h.Sum(nil))
}

func GenerateDeviceID() string {
	return uuid.New().String()
}

func GenerateUserID() string {
	return uuid.New().String()
}

func GenerateAuditLogID() string {
	return uuid.New().String()
}

func ShouldAutoRefresh(claims *CustomClaims) bool {
	if claims.TokenType != "access" {
		return false
	}
	timeLeft := time.Until(claims.ExpiresAt.Time)
	return timeLeft > 0 && timeLeft <= TokenAutoRefreshWindow
}

func GetTokenFromHeader(authHeader string) (string, error) {
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || parts[0] != "Bearer" {
		return "", fmt.Errorf("invalid authorization header format")
	}
	return parts[1], nil
}

func RevokeAllUserTokens(userID string) error {
	user, exists := store.GetUserByID(userID)
	if !exists {
		return ErrUserNotFound
	}

	user.TokenVersion++
	return store.UpdateUser(user)
}

func KickUserDevices(userID string, excludeDeviceID string) error {
	devices := store.GetUserDevices(userID)
	for _, device := range devices {
		if device.ID != excludeDeviceID {
			store.RemoveDevice(device.ID)
		}
	}
	return RevokeAllUserTokens(userID)
}

func HasRole(user *User, role Role) bool {
	for _, r := range user.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func HasAnyRole(user *User, roles ...Role) bool {
	for _, r := range roles {
		if HasRole(user, r) {
			return true
		}
	}
	return false
}
