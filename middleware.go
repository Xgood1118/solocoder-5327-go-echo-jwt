package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

type UserContext struct {
	UserID   string
	Username string
	Roles    []Role
	DeviceID string
}

const (
	UserContextKey = "user"
	DeviceIDKey    = "device_id"
)

func JWTAuthMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			authHeader := c.Request().Header.Get("Authorization")
			if authHeader == "" {
				return c.JSON(http.StatusUnauthorized, map[string]string{
					"error":  "unauthorized",
					"reason": "missing authorization header",
				})
			}

			tokenString, err := GetTokenFromHeader(authHeader)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]string{
					"error":  "unauthorized",
					"reason": "invalid authorization header format",
				})
			}

			claims, err := ValidateAccessToken(tokenString)
			if err != nil {
				reason := "invalid token"
				if errors.Is(err, jwt.ErrTokenExpired) || strings.Contains(err.Error(), "expired") {
					reason = "token expired"
				} else if errors.Is(err, ErrTokenBlacklisted) {
					reason = "token has been revoked"
				} else if errors.Is(err, ErrTokenRevoked) {
					reason = "account security status changed, please login again"
				} else if errors.Is(err, ErrUserNotFound) {
					reason = "user not found"
				}

				return c.JSON(http.StatusUnauthorized, map[string]string{
					"error":  "unauthorized",
					"reason": reason,
				})
			}

			userCtx := &UserContext{
				UserID:   claims.UserID,
				Username: claims.Username,
				Roles:    claims.Roles,
				DeviceID: claims.DeviceID,
			}
			c.Set(UserContextKey, userCtx)
			c.Set("token_claims", claims)
			c.Set("raw_token", tokenString)

			if ShouldAutoRefresh(claims) {
				user, exists := store.GetUserByID(claims.UserID)
				if exists && user.Status == StatusActive {
					newPair, err := GenerateTokenPair(user, claims.DeviceID)
					if err == nil {
						c.Response().Header().Set("X-Token-Refreshed", "true")
						c.Response().Header().Set("X-New-Access-Token", newPair.AccessToken)
					}
				}
			}

			return next(c)
		}
	}
}

func RequireRole(roles ...Role) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			userCtx, ok := c.Get(UserContextKey).(*UserContext)
			if !ok {
				return c.JSON(http.StatusUnauthorized, map[string]string{
					"error":  "unauthorized",
					"reason": "user context not found",
				})
			}

			user, exists := store.GetUserByID(userCtx.UserID)
			if !exists {
				return c.JSON(http.StatusForbidden, map[string]string{
					"error":  "forbidden",
					"reason": "user not found",
				})
			}

			hasPermission := false
			for _, requiredRole := range roles {
				if HasRole(user, requiredRole) {
					hasPermission = true
					break
				}
			}

			if !hasPermission {
				roleNames := make([]string, len(roles))
				for i, r := range roles {
					roleNames[i] = string(r)
				}
				return c.JSON(http.StatusForbidden, map[string]string{
					"error":    "forbidden",
					"reason":   "insufficient permissions",
					"required": strings.Join(roleNames, ", "),
				})
			}

			return next(c)
		}
	}
}

func RequireAnyRole(roles ...Role) echo.MiddlewareFunc {
	return RequireRole(roles...)
}

func DeviceFingerprintMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			ip := c.RealIP()
			userAgent := c.Request().UserAgent()
			fingerprint := GenerateDeviceFingerprint(ip, userAgent)

			c.Set("client_ip", ip)
			c.Set("user_agent", userAgent)
			c.Set("device_fingerprint", fingerprint)

			return next(c)
		}
	}
}

func AuditLogMiddleware(action string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			err := next(c)

			userCtx, ok := c.Get(UserContextKey).(*UserContext)
			username := ""
			userID := ""
			if ok {
				username = userCtx.Username
				userID = userCtx.UserID
			}

			ip, _ := c.Get("client_ip").(string)
			userAgent, _ := c.Get("user_agent").(string)

			success := err == nil
			reason := ""
			if err != nil {
				reason = err.Error()
			}

			log := &AuditLog{
				ID:        GenerateAuditLogID(),
				UserID:    userID,
				Username:  username,
				Action:    action,
				IP:        ip,
				UserAgent: userAgent,
				Success:   success,
				Reason:    reason,
				Timestamp: time.Now(),
			}
			store.AddAuditLog(log)

			return err
		}
	}
}

func GetUserFromContext(c echo.Context) *UserContext {
	userCtx, ok := c.Get(UserContextKey).(*UserContext)
	if !ok {
		return nil
	}
	return userCtx
}
