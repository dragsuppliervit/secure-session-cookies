import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { BankPage } from './pages/BankPage.js';
import { ConsolePage } from './pages/ConsolePage.js';

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/console" replace />} />
        <Route path="/console" element={<ConsolePage />} />
        <Route path="/bank" element={<BankPage />} />
        <Route path="*" element={<Navigate to="/console" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
