import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { App } from './App';

afterEach(cleanup);

describe('dashboard', () => {
  it('renders the local permission report', () => {
    render(<App />);
    expect(screen.getByText('Catatan Fokus')).toBeTruthy();
    expect(screen.getByText('activeTab')).toBeTruthy();
    expect(screen.getByText('100% analisis lokal')).toBeTruthy();
  });

  it('shows permission drift demo', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Lihat demo permission drift' }));
    expect(screen.getByText('Permission drift')).toBeTruthy();
    expect(screen.getByText('+ cookies')).toBeTruthy();
    expect(screen.getByText('nativeMessaging')).toBeTruthy();
  });
});
