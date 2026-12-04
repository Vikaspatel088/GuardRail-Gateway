import React, { createContext, useContext, useState } from 'react';

interface AuthContextType {
  adminToken: string | null;
  setAdminToken: (token: string | null) => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType>({
  adminToken: null,
  setAdminToken: () => {},
  logout: () => {},
});

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  // Stored strictly in React memory state — never persisted in localStorage or cookies
  const [adminToken, setAdminToken] = useState<string | null>(null);

  const logout = () => {
    setAdminToken(null);
  };

  return (
    <AuthContext.Provider value={{ adminToken, setAdminToken, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
