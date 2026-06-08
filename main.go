package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func main() {
	store = NewStore()

	if err := InitJWT(); err != nil {
		log.Fatalf("Failed to initialize JWT: %v", err)
	}

	if err := seedDefaultUsers(); err != nil {
		log.Fatalf("Failed to seed default users: %v", err)
	}

	e := echo.New()

	e.Use(middleware.Logger())
	e.Use(middleware.Recover())
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: []string{"*"},
		AllowMethods: []string{echo.GET, echo.POST, echo.PUT, echo.DELETE, echo.OPTIONS},
		AllowHeaders: []string{echo.HeaderOrigin, echo.HeaderContentType, echo.HeaderAccept, echo.HeaderAuthorization},
	}))
	e.Use(DeviceFingerprintMiddleware())

	e.GET("/health", HealthCheck)

	api := e.Group("/api")

	api.POST("/login", Login)

	auth := api.Group("/auth")
	auth.POST("/login", Login)
	auth.POST("/refresh", RefreshToken)

	user := api.Group("/user")
	user.Use(JWTAuthMiddleware())
	user.GET("/profile", GetProfile)
	user.POST("/change-password", ChangePassword)
	user.GET("/devices", ListDevices)
	user.DELETE("/devices/:id", LogoutDevice)
	user.POST("/logout", Logout)
	user.POST("/logout-all", LogoutAllDevices)

	admin := api.Group("/admin")
	admin.Use(JWTAuthMiddleware())
	admin.Use(RequireRole(RoleAdmin, RoleSuperAdmin, RoleTenantAdmin))

	admin.GET("/users", ListUsers)
	admin.GET("/users/:id", GetUser)
	admin.POST("/users", CreateUser)
	admin.PUT("/users/:id", UpdateUser)
	admin.DELETE("/users/:id", DeleteUser)
	admin.POST("/users/:id/kick", KickUser)
	admin.GET("/audit-logs", ListAuditLogs)

	guest := api.Group("/guest")
	guest.GET("/info", func(c echo.Context) error {
		return c.JSON(200, map[string]string{
			"message": "This is a guest accessible endpoint",
		})
	})

	go startBlacklistCleaner()

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	fmt.Printf("\n🚀 JWT Auth Service starting on port %s\n", port)
	fmt.Println("   Default admin: admin / Admin123!")
	fmt.Println("   Default user:  user / User123!\n")

	log.Fatal(e.Start(":" + port))
}

func seedDefaultUsers() error {
	adminPassword := "Admin123!"
	adminHash, err := HashPassword(adminPassword)
	if err != nil {
		return fmt.Errorf("failed to hash admin password: %w", err)
	}

	now := time.Now()
	adminUser := &User{
		ID:                   GenerateUserID(),
		Username:             "admin",
		Email:                "admin@example.com",
		PasswordHash:         adminHash,
		Roles:                []Role{RoleSuperAdmin, RoleAdmin},
		Status:               StatusActive,
		TokenVersion:         1,
		LastPasswordChangeAt: &now,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := store.CreateUser(adminUser); err != nil {
		return fmt.Errorf("failed to create admin user: %w", err)
	}

	userPassword := "User123!"
	userHash, err := HashPassword(userPassword)
	if err != nil {
		return fmt.Errorf("failed to hash user password: %w", err)
	}

	normalUser := &User{
		ID:                   GenerateUserID(),
		Username:             "user",
		Email:                "user@example.com",
		PasswordHash:         userHash,
		Roles:                []Role{RoleUser},
		Status:               StatusActive,
		TokenVersion:         1,
		LastPasswordChangeAt: &now,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := store.CreateUser(normalUser); err != nil {
		return fmt.Errorf("failed to create normal user: %w", err)
	}

	return nil
}

func startBlacklistCleaner() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for range ticker.C {
		store.CleanupBlacklists()
		log.Println("Blacklist cleanup completed")
	}
}
