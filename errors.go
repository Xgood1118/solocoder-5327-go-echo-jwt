package main

import "errors"

var (
	ErrUserExists     = errors.New("user already exists")
	ErrEmailExists    = errors.New("email already exists")
	ErrUserNotFound   = errors.New("user not found")
	ErrInvalidPassword = errors.New("invalid password")
	ErrAccountLocked  = errors.New("account is locked")
	ErrAccountDisabled = errors.New("account is disabled")
	ErrAccountPending = errors.New("account is pending activation")
	ErrInvalidToken   = errors.New("invalid token")
	ErrTokenExpired   = errors.New("token expired")
	ErrTokenBlacklisted = errors.New("token is blacklisted")
	ErrTokenRevoked   = errors.New("token has been revoked")
	ErrPermissionDenied = errors.New("permission denied")
	WeakPasswordError = errors.New("password does not meet strength requirements")
)
