import { test, expect } from "@playwright/test";

// The Automation page end to end: sections, templates, and — when the
// node-red container is up — the embedded editor itself. The editor
// checks skip cleanly when node-red is down or has no token yet, so the
// suite still passes on a stack mid-setup.

async function registerAndSignIn(page) {
  await page.goto("/register");
  const email = `e2e-automation-${Date.now()}@test.local`;
  await page.fill('input[name="email"], input[type="email"]', email);
  await page.fill('input[name="password"], input[type="password"]', "TestPass123!");
  await page.click('button[type="submit"]');
  await expect(page.locator('[role="main"], #main-content')).toBeVisible({ timeout: 15_000 });
}

test.describe("Automation", () => {
  test("page shows its sections and the templates table", async ({ page }) => {
    await registerAndSignIn(page);
    await page.goto("/automation");

    // The section sidebar.
    for (const label of ["Templates", "Flows", "Activity", "Files"]) {
      await expect(page.getByRole("button", { name: label })).toBeVisible({ timeout: 10_000 });
    }

    // Templates list all 61 starter flows plus the 3 system flows (needs
    // node-red up; the page shows an unreachable state otherwise).
    await page.getByRole("button", { name: "Templates" }).click();
    const unreachable = page.getByText("Templates are not reachable");
    const loaded = page.getByText("templates loaded");
    await expect(unreachable.or(loaded)).toBeVisible({ timeout: 20_000 });
    if (await unreachable.isVisible()) {
      test.skip(true, "node-red (compose profile: automation) is not running");
    }
    await expect(page.getByText("64 templates loaded")).toBeVisible();
  });

  test("editor loads and a template import lands as a disabled flow", async ({ page }) => {
    const probe = await page.request.fetch("/automation/", { method: "HEAD", failOnStatusCode: false });
    test.skip(!probe.ok(), "node-red (compose profile: automation) is not running");

    await registerAndSignIn(page);
    await page.goto("/automation");

    // The embedded editor comes up signed in (no Node-RED login).
    const frame = page.frameLocator('iframe[title="Flow editor"]');
    await expect(frame.locator("#red-ui-workspace")).toBeVisible({ timeout: 30_000 });

    // Import a starter flow from the Templates section.
    await page.getByRole("button", { name: "Templates" }).click();
    await expect(page.getByText("44 templates loaded")).toBeVisible({ timeout: 20_000 });
    await page.getByRole("button", { name: "Add" }).first().click();
    await expect(page.getByText(/Added ".+" as a disabled flow/)).toBeVisible({ timeout: 15_000 });

    // It shows on the Flows list as disabled.
    await page.getByRole("button", { name: "Flows" }).click();
    await expect(page.getByText("disabled").first()).toBeVisible({ timeout: 15_000 });
  });
});
