package main

import (
	"net/http"
	"time"

	"github.com/labstack/echo/v4"
)

type LoginRequest struct {
	Username string `json:"username" validate:"required"`
	Password string `json:"password" validate:"required"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type CreateUserRequest struct {
	Username string `json:"username" validate:"required"`
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
	Roles    []Role `json:"roles"`
}

type UpdateUserRequest struct {
	Email  *string   `json:"email"`
	Roles  *[]Role   `json:"roles"`
	Status *UserStatus `json:"status"`
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password" validate:"required"`
	NewPassword string `json:"new_password" validate:"required"`
}

func HealthCheck(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]interface{}{
		"status": "healthy",
		"time":   time.Now().Format(time.RFC3339),
	})
}

func Login(c echo.Context) error {
	var req LoginRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	fingerprint := GenerateDeviceFingerprint(ip, userAgent)

	addAuditLog(req.Username, "", "login_attempt", ip, userAgent, false, "")

	if locked, unlockAt := store.IsAccountLocked(req.Username); locked {
		addAuditLog(req.Username, "", "login_failed", ip, userAgent, false, "account locked")
		return c.JSON(http.StatusLocked, map[string]interface{}{
			"error":   "account locked",
			"reason":  "too many failed login attempts",
			"unlock_at": unlockAt.Format(time.RFC3339),
		})
	}

	user, exists := store.GetUserByUsername(req.Username)
	if !exists {
		addAuditLog(req.Username, "", "login_failed", ip, userAgent, false, "user not found")
		return c.JSON(http.StatusUnauthorized, map[string]string{
			"error":  "invalid credentials",
			"reason": "username or password incorrect",
		})
	}

	if user.Status == StatusDisabled {
		addAuditLog(user.Username, user.ID, "login_failed", ip, userAgent, false, "account disabled")
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "account disabled",
			"reason": "your account has been disabled by administrator",
		})
	}

	if user.Status == StatusPending {
		addAuditLog(user.Username, user.ID, "login_failed", ip, userAgent, false, "account pending activation")
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "account pending",
			"reason": "please verify your email first",
		})
	}

	if !CheckPassword(req.Password, user.PasswordHash) {
		attempt := store.IncrementLoginAttempt(req.Username)
		reason := "invalid password"

		if attempt.Count >= MaxLoginAttempts {
			store.LockAccount(req.Username, LockoutDuration)
			reason = "too many failed attempts, account locked"
			addAuditLog(user.Username, user.ID, "account_locked", ip, userAgent, true, "max login attempts reached")
		}

		addAuditLog(user.Username, user.ID, "login_failed", ip, userAgent, false, reason)
		return c.JSON(http.StatusUnauthorized, map[string]string{
			"error":  "invalid credentials",
			"reason": "username or password incorrect",
		})
	}

	store.ResetLoginAttempt(req.Username)

	deviceID := GenerateDeviceID()
	device := &Device{
		ID:          deviceID,
		UserID:      user.ID,
		IP:          ip,
		UserAgent:   userAgent,
		Fingerprint: fingerprint,
		LastSeen:    time.Now(),
		CreatedAt:   time.Now(),
	}
	store.AddDevice(device)

	now := time.Now()
	user.LastLoginAt = &now
	store.UpdateUser(user)

	tokenPair, err := GenerateTokenPair(user, deviceID)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to generate tokens",
		})
	}

	addAuditLog(user.Username, user.ID, "login_success", ip, userAgent, true, "")

	return c.JSON(http.StatusOK, map[string]interface{}{
		"access_token":  tokenPair.AccessToken,
		"refresh_token": tokenPair.RefreshToken,
		"expires_in":    tokenPair.ExpiresIn,
		"token_type":    tokenPair.TokenType,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
			"roles":    user.Roles,
			"status":   user.Status,
		},
		"device_id": deviceID,
	})
}

func RefreshToken(c echo.Context) error {
	var req RefreshRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()

	newPair, deviceID, err := RefreshTokens(req.RefreshToken)
	if err != nil {
		addAuditLog("", "", "refresh_failed", ip, userAgent, false, err.Error())
		return c.JSON(http.StatusUnauthorized, map[string]string{
			"error":  "invalid refresh token",
			"reason": err.Error(),
		})
	}

	addAuditLog("", "", "refresh_success", ip, userAgent, true, "")

	device, exists := store.GetDevice(deviceID)
	if exists {
		device.LastSeen = time.Now()
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"access_token":  newPair.AccessToken,
		"refresh_token": newPair.RefreshToken,
		"expires_in":    newPair.ExpiresIn,
		"token_type":    newPair.TokenType,
	})
}

func Logout(c echo.Context) error {
	userCtx := GetUserFromContext(c)
	rawToken, _ := c.Get("raw_token").(string)

	claims, _ := c.Get("token_claims").(*CustomClaims)
	if claims != nil {
		store.AddToAccessBlacklist(rawToken, claims.ExpiresAt.Time, "user_logout")
		store.RemoveDevice(claims.DeviceID)
	}

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(userCtx.Username, userCtx.UserID, "logout", ip, userAgent, true, "")

	return c.JSON(http.StatusOK, map[string]string{
		"message": "logged out successfully",
	})
}

func LogoutAllDevices(c echo.Context) error {
	userCtx := GetUserFromContext(c)

	err := RevokeAllUserTokens(userCtx.UserID)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to revoke tokens",
		})
	}

	store.RemoveAllUserDevices(userCtx.UserID)

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(userCtx.Username, userCtx.UserID, "logout_all_devices", ip, userAgent, true, "")

	return c.JSON(http.StatusOK, map[string]string{
		"message": "all devices logged out",
	})
}

func GetProfile(c echo.Context) error {
	userCtx := GetUserFromContext(c)

	user, exists := store.GetUserByID(userCtx.UserID)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"id":                      user.ID,
		"username":                user.Username,
		"email":                   user.Email,
		"roles":                   user.Roles,
		"status":                  user.Status,
		"last_login_at":           user.LastLoginAt,
		"last_password_change_at": user.LastPasswordChangeAt,
		"password_expires_at":     user.PasswordExpiresAt,
		"mfa_enabled":             user.MFAEnabled,
		"created_at":              user.CreatedAt,
	})
}

func ChangePassword(c echo.Context) error {
	userCtx := GetUserFromContext(c)

	var req ChangePasswordRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	user, exists := store.GetUserByID(userCtx.UserID)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	if !CheckPassword(req.OldPassword, user.PasswordHash) {
		ip := c.RealIP()
		userAgent := c.Request().UserAgent()
		addAuditLog(user.Username, user.ID, "change_password_failed", ip, userAgent, false, "old password incorrect")
		return c.JSON(http.StatusUnauthorized, map[string]string{
			"error":  "invalid old password",
			"reason": "the old password you entered is incorrect",
		})
	}

	if err := ValidatePasswordStrength(req.NewPassword); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "weak password",
			"reason": err.Error(),
		})
	}

	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to hash password",
		})
	}

	user.PasswordHash = newHash
	now := time.Now()
	user.LastPasswordChangeAt = &now
	expiresAt := now.AddDate(0, 0, 90)
	user.PasswordExpiresAt = &expiresAt
	user.TokenVersion++

	if err := store.UpdateUser(user); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to update user",
		})
	}

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(user.Username, user.ID, "password_changed", ip, userAgent, true, "")

	return c.JSON(http.StatusOK, map[string]string{
		"message": "password changed successfully, please login again",
	})
}

func ListDevices(c echo.Context) error {
	userCtx := GetUserFromContext(c)

	devices := store.GetUserDevices(userCtx.UserID)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"devices": devices,
		"count":   len(devices),
	})
}

func LogoutDevice(c echo.Context) error {
	userCtx := GetUserFromContext(c)
	deviceID := c.Param("id")

	device, exists := store.GetDevice(deviceID)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "device not found",
		})
	}

	if device.UserID != userCtx.UserID {
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "forbidden",
			"reason": "you can only logout your own devices",
		})
	}

	store.RemoveDevice(deviceID)

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(userCtx.Username, userCtx.UserID, "logout_device", ip, userAgent, true, "device_id: "+deviceID)

	return c.JSON(http.StatusOK, map[string]string{
		"message": "device logged out",
	})
}

func ListUsers(c echo.Context) error {
	users := store.ListUsers()

	result := make([]map[string]interface{}, 0, len(users))
	for _, u := range users {
		result = append(result, map[string]interface{}{
			"id":         u.ID,
			"username":   u.Username,
			"email":      u.Email,
			"roles":      u.Roles,
			"status":     u.Status,
			"tenant_id":  u.TenantID,
			"team_id":    u.TeamID,
			"created_at": u.CreatedAt,
			"updated_at": u.UpdatedAt,
		})
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"users": result,
		"count": len(result),
	})
}

func GetUser(c echo.Context) error {
	id := c.Param("id")

	user, exists := store.GetUserByID(id)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"id":                      user.ID,
		"username":                user.Username,
		"email":                   user.Email,
		"roles":                   user.Roles,
		"status":                  user.Status,
		"tenant_id":               user.TenantID,
		"team_id":                 user.TeamID,
		"last_login_at":           user.LastLoginAt,
		"last_password_change_at": user.LastPasswordChangeAt,
		"password_expires_at":     user.PasswordExpiresAt,
		"mfa_enabled":             user.MFAEnabled,
		"created_at":              user.CreatedAt,
		"updated_at":              user.UpdatedAt,
	})
}

func CreateUser(c echo.Context) error {
	var req CreateUserRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	if err := ValidatePasswordStrength(req.Password); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "weak password",
			"reason": err.Error(),
		})
	}

	passwordHash, err := HashPassword(req.Password)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to hash password",
		})
	}

	if len(req.Roles) == 0 {
		req.Roles = []Role{RoleUser}
	}

	now := time.Now()
	user := &User{
		ID:                   GenerateUserID(),
		Username:             req.Username,
		Email:                req.Email,
		PasswordHash:         passwordHash,
		Roles:                req.Roles,
		Status:               StatusActive,
		TokenVersion:         1,
		LastPasswordChangeAt: &now,
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	if err := store.CreateUser(user); err != nil {
		return c.JSON(http.StatusConflict, map[string]string{
			"error":  "user already exists",
			"reason": err.Error(),
		})
	}

	adminCtx := GetUserFromContext(c)
	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(adminCtx.Username, adminCtx.UserID, "create_user", ip, userAgent, true, "created user: "+user.Username)

	return c.JSON(http.StatusCreated, map[string]interface{}{
		"id":         user.ID,
		"username":   user.Username,
		"email":      user.Email,
		"roles":      user.Roles,
		"status":     user.Status,
		"created_at": user.CreatedAt,
	})
}

func UpdateUser(c echo.Context) error {
	id := c.Param("id")

	var req UpdateUserRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error": "invalid request body",
		})
	}

	user, exists := store.GetUserByID(id)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	if req.Email != nil {
		user.Email = *req.Email
	}
	if req.Roles != nil {
		user.Roles = *req.Roles
	}
	if req.Status != nil {
		user.Status = *req.Status
	}

	if err := store.UpdateUser(user); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to update user",
		})
	}

	adminCtx := GetUserFromContext(c)
	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(adminCtx.Username, adminCtx.UserID, "update_user", ip, userAgent, true, "updated user: "+user.Username)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"message": "user updated",
	})
}

func DeleteUser(c echo.Context) error {
	id := c.Param("id")

	user, exists := store.GetUserByID(id)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	_ = RevokeAllUserTokens(id)
	store.RemoveAllUserDevices(id)

	if err := store.DeleteUser(id); err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to delete user",
		})
	}

	adminCtx := GetUserFromContext(c)
	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(adminCtx.Username, adminCtx.UserID, "delete_user", ip, userAgent, true, "deleted user: "+user.Username)

	return c.JSON(http.StatusOK, map[string]string{
		"message": "user deleted",
	})
}

func KickUser(c echo.Context) error {
	userID := c.Param("id")

	user, exists := store.GetUserByID(userID)
	if !exists {
		return c.JSON(http.StatusNotFound, map[string]string{
			"error": "user not found",
		})
	}

	adminCtx := GetUserFromContext(c)

	err := RevokeAllUserTokens(userID)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error": "failed to kick user",
		})
	}

	store.RemoveAllUserDevices(userID)

	ip := c.RealIP()
	userAgent := c.Request().UserAgent()
	addAuditLog(adminCtx.Username, adminCtx.UserID, "kick_user", ip, userAgent, true, "kicked user: "+user.Username)

	return c.JSON(http.StatusOK, map[string]string{
		"message": "user kicked, all sessions revoked",
	})
}

func ListAuditLogs(c echo.Context) error {
	limit := 50
	offset := 0

	logs := store.ListAuditLogs(limit, offset)

	return c.JSON(http.StatusOK, map[string]interface{}{
		"logs":  logs,
		"count": len(logs),
	})
}

func addAuditLog(username, userID, action, ip, userAgent string, success bool, reason string) {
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
}
