import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import App from '../App';
import { base64UrlEncodeString } from '../utils/base64url';

describe('Forticise JWT Inspector UI', () => {
  it('renders branding, privacy notice, and decodes a pasted token as Unverified', async () => {
    render(<App />);
    expect(screen.getByText('FORTICISE')).toBeInTheDocument();
    expect(
      screen.getByText(/Your JWT data stays in your browser\. Forticise does not receive your token\./i)
    ).toBeInTheDocument();

    const h = base64UrlEncodeString(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const p = base64UrlEncodeString(JSON.stringify({ sub: 'ui-test-subject', role: 'viewer' }));
    const input = screen.getByLabelText(/Compact JWT token input/i);
    fireEvent.change(input, { target: { value: `${h}.${p}.demo_sig` } });

    await waitFor(() => {
      expect(screen.getByText(/ui-test-subject/)).toBeInTheDocument();
      expect(screen.getAllByText('Unverified').length).toBeGreaterThan(0);
    });
  });
});
