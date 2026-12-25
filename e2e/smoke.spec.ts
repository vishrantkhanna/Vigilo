// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { expect, test } from '@playwright/test';

const email = 'admin@vigilo.example';
const password = process.env.VIGILO_ADMIN_PASSWORD ?? '';

test('sign in, overview grade, findings, detail and global search', async ({ page }) => {
  test.skip(!password, 'Set VIGILO_ADMIN_PASSWORD to run the smoke test');

  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();

  // Overview shows an exposure grade A to F
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  const grade = page.getByTestId('exposure-grade');
  await expect(grade).toBeVisible();
  await expect(grade).toHaveText(/^[A-F]$/);

  // Findings list and a finding detail
  await page.getByRole('link', { name: 'Findings', exact: true }).first().click();
  await expect(page.getByRole('heading', { name: 'Findings', exact: true })).toBeVisible();
  const firstRow = page.locator('table tbody tr').first();
  await expect(firstRow).toBeVisible();
  await firstRow.locator('td a').first().click();
  await expect(page).toHaveURL(/\/findings\/[^/]+$/);
  await expect(page.getByText('Risk Score Breakdown').first()).toBeVisible();

  // Global search with "/"
  await page.locator('h1').first().click();
  await page.keyboard.press('/');
  const search = page.getByRole('combobox', { name: 'Search' });
  await expect(search).toBeFocused();
  await search.fill('CVE');
  const option = page.getByRole('listbox').getByRole('option').first();
  await expect(option).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(search).toBeHidden();
});
