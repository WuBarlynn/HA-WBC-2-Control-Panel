package device

import (
	"context"
	"errors"

	"ha-wbc-console/internal/store"
	"ha-wbc-console/internal/wbc"
)

func (s *Service) currentToken(id string) string {
	dev, ok := s.store.Device(id)
	if !ok {
		return ""
	}
	return dev.Token
}

// EnsureToken 返回可用设备令牌;并发登录按设备与配置版本合并。
func (s *Service) EnsureToken(ctx context.Context, id string) (string, error) {
	dev, ver, err := s.load(id)
	if err != nil {
		return "", err
	}
	if tok := s.currentToken(id); tok != "" {
		return tok, nil
	}
	return s.loginOnce(ctx, dev, ver, "")
}

func (s *Service) loginOnce(ctx context.Context, snap store.Device, ver uint64, stale string) (string, error) {
	if tok := s.currentToken(snap.ID); tok != "" && tok != stale {
		return tok, nil
	}
	key := loginKey(snap.ID, ver)
	s.mu.Lock()
	if call, ok := s.logins[key]; ok {
		s.mu.Unlock()
		select {
		case <-call.done:
			return call.token, call.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	call := &loginCall{done: make(chan struct{})}
	s.logins[key] = call
	s.mu.Unlock()

	token, err := s.wbc.Login(ctx, snap.Addr, snap.Password)
	if err == nil {
		if s.versionOf(snap.ID) == ver {
			s.saveToken(snap.ID, ver, snap, token)
			if latest := s.currentToken(snap.ID); latest != "" {
				token = latest
			}
		} else {
			err = store.ErrNotFound
			token = ""
		}
	}
	call.token = token
	call.err = err
	close(call.done)

	s.mu.Lock()
	if s.logins[key] == call {
		delete(s.logins, key)
	}
	s.mu.Unlock()
	return token, err
}

func (s *Service) refreshToken(ctx context.Context, id string, stale string) (string, uint64, store.Device, error) {
	dev, ver, err := s.load(id)
	if err != nil {
		return "", 0, store.Device{}, err
	}
	if tok := s.currentToken(id); tok != "" && tok != stale {
		return tok, ver, dev, nil
	}
	tok, err := s.loginOnce(ctx, dev, ver, stale)
	return tok, ver, dev, err
}

func (s *Service) callRead(ctx context.Context, id string, fn func(store.Device, string) (map[string]any, error)) (map[string]any, error) {
	dev, ver, err := s.load(id)
	if err != nil {
		return nil, err
	}
	token := dev.Token
	if token == "" {
		token, err = s.loginOnce(ctx, dev, ver, "")
		if err != nil {
			return nil, err
		}
		dev, _, err = s.load(id)
		if err != nil {
			return nil, err
		}
	}
	res, err := fn(dev, token)
	if err == nil || !wbc.TokenInvalid(err) {
		return res, err
	}
	token, _, dev, err = s.refreshToken(ctx, id, token)
	if err != nil {
		return nil, err
	}
	res, err = fn(dev, token)
	if wbc.TokenInvalid(err) {
		return res, err
	}
	return res, err
}

func (s *Service) callWrite(ctx context.Context, id, op string, fn func(store.Device, string) (map[string]any, error)) (map[string]any, error) {
	dev, ver, err := s.load(id)
	if err != nil {
		return nil, err
	}
	token := dev.Token
	if token == "" {
		token, err = s.loginOnce(ctx, dev, ver, "")
		if err != nil {
			return nil, err
		}
		dev, _, err = s.load(id)
		if err != nil {
			return nil, err
		}
	}
	res, err := fn(dev, token)
	if err == nil {
		return res, nil
	}
	if wbc.TokenInvalid(err) {
		token, _, dev, loginErr := s.refreshToken(ctx, id, token)
		if loginErr != nil {
			return nil, loginErr
		}
		return fn(dev, token)
	}
	if wbc.IsNetworkError(err) || ctx.Err() != nil {
		return nil, &UnknownResultError{Op: op, Err: err}
	}
	var de *wbc.DeviceError
	if errors.As(err, &de) && de.Kind == wbc.KindFormat {
		return nil, &UnknownResultError{Op: op, Err: err}
	}
	return res, err
}
