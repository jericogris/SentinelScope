import { test, expect } from '@playwright/test';

test.describe('SentinelScope E2E Workflow', () => {
  // Test security boundaries: Invalid project access, secret leakage, etc.
  
  test('Complete End-to-End Workflow', async ({ page }) => {
    // 1. Create user / Login
    await page.goto('/login');
    await expect(page).toHaveTitle(/SentinelScope/);
    
    // Fill login form (assuming demo admin exists from DB seed)
    await page.fill('input[type="email"]', 'demo@sentinelscope.local');
    await page.fill('input[type="password"]', 'demo_no_login_needed');
    await page.click('button[type="submit"]');

    // Wait for navigation to dashboard
    await expect(page.locator('text=Executive Dashboard')).toBeVisible({ timeout: 10000 });

    // 3. Create project
    await page.goto('/projects');
    await page.click('text=New Project');
    await page.fill('input[name="name"]', 'Playwright Test Project');
    await page.fill('textarea[name="description"]', 'E2E Testing Project');
    await page.click('button:has-text("Create Project")');

    // 4. Create authorized demo target
    await page.goto('/targets');
    await page.click('text=New Target');
    await page.fill('input[name="name"]', 'SentinelScope Demo Target');
    await page.fill('input[name="target_url"]', 'http://demo-target:8080');
    await page.fill('input[name="authorization_contact"]', 'demo@sentinelscope.local');
    // Check authorization confirmed
    await page.check('input[name="authorization_confirmed"]');
    await page.click('button:has-text("Register Target")');

    // 6. Start assessment
    await page.goto('/assessments');
    await page.click('text=New Assessment');
    // Select the target we just created
    await page.selectOption('select[name="target_id"]', { label: 'SentinelScope Demo Target' });
    await page.selectOption('select[name="profile"]', 'FULL_AUDIT');
    await page.click('button:has-text("Start Assessment")');

    // Wait for assessment to complete
    await expect(page.locator('text=COMPLETED')).toBeVisible({ timeout: 45000 });

    // 12. Check Findings
    await page.goto('/findings');
    // We should see findings from the demo target
    const findingsList = page.locator('.finding-card');
    await expect(findingsList.first()).toBeVisible();

    // 14. Mark finding ready for re-test
    await findingsList.first().click();
    await page.selectOption('select[name="remediation_status"]', 'READY_FOR_RETEST');
    await page.click('button:has-text("Update Status")');

    // 15. Run re-test
    await page.click('button:has-text("Run Re-Test")');
    await expect(page.locator('text=Re-Test Results')).toBeVisible({ timeout: 15000 });

    // 13. Generate report
    await page.goto('/reports');
    await page.click('button:has-text("Generate Executive Report")');
    await expect(page.locator('text=Executive Summary')).toBeVisible();
  });

  test('Security Boundary: Unauthorized User', async ({ page }) => {
    // Attempt to access dashboard without login
    await page.goto('/dashboard');
    // Should redirect to login
    await expect(page).toHaveURL(/.*\/login/);
  });
});
