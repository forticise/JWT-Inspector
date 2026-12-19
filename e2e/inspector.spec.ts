import { test, expect } from '@playwright/test';

test.describe('Forticise JWT Inspector E2E', () => {
  test('loads demo HS256 token, verifies signature, and navigates tools', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('FORTICISE')).toBeVisible();

    await page.getByRole('button', { name: 'Load HS256 Demo Token' }).click();
    await expect(page.getByText('Unverified')).toBeVisible();

    await page.getByRole('button', { name: 'Verify Signature' }).first().click();
    await expect(page.getByText(/Signature verified/i)).toBeVisible();

    await page.getByRole('link', { name: 'JWKS' }).click();
    await expect(page.getByRole('heading', { name: 'JWKS Inspector' })).toBeVisible();

    await page.getByRole('link', { name: 'Compare' }).click();
    await expect(page.getByRole('heading', { name: 'Token Comparison' })).toBeVisible();

    await page.getByRole('link', { name: 'Docs' }).click();
    await expect(page.getByRole('heading', { name: /Documentation/i })).toBeVisible();
  });
});
