'use client';

import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { User, UserRole } from '@/types';
import { api, authStorage } from '@/lib/api';

interface AuthContextType {
  user: User | null;
  token: string | null;
  role: UserRole | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string, role?: UserRole) => Promise<void>;
  logout: () => Promise<void>;
  hasRole: (roles: UserRole[]) => boolean;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  const refreshUser = useCallback(async () => {
    const existingToken = authStorage.getToken();
    if (!existingToken) {
      setUser(null);
      setToken(null);
      setLoading(false);
      return;
    }
    try {
      setToken(existingToken);
      const profile = await api.getMe();
      setUser(profile);
    } catch {
      // Token might be invalid/revoked
      authStorage.clearToken();
      setUser(null);
      setToken(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Initial check from storage
    const cachedUser = authStorage.getUser();
    const cachedToken = authStorage.getToken();
    if (cachedUser && cachedToken) {
      setUser(cachedUser);
      setToken(cachedToken);
    }
    refreshUser();
  }, [refreshUser]);

  const login = async (email: string, password: string) => {
    const resp = await api.login({ email, password });
    setUser(resp.user);
    setToken(resp.access_token);
  };

  const register = async (name: string, email: string, password: string, role?: UserRole) => {
    await api.register({ name, email, password, role });
    // After register, immediately log in
    await login(email, password);
  };

  const logout = async () => {
    await api.logout();
    setUser(null);
    setToken(null);
    if (typeof window !== 'undefined') {
      window.location.href = '/login';
    }
  };

  const hasRole = (roles: UserRole[]): boolean => {
    if (!user) return false;
    return roles.includes(user.role);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        role: user?.role || null,
        loading,
        login,
        register,
        logout,
        hasRole,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
