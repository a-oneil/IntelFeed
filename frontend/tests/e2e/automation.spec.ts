import { test, expect, type Page } from "@playwright/test";

// The Automation page end to end, against the dev stack.
//
// The editor and template tests need node-red running with its service
// token set (scripts/ops/nodered_token.sh) and an account that may open the
// editor. They skip when node-red does not answer, or when the instance
// keeps the editor to admins and the test account is not one.

async function registerAndSignIn(page: Page) {
  await page.goto("/register");
  const email = `e2e-automation-${Date.now()}@test.local`;
  await page.fill('input[name="email"], input[type="email"]', email);
  await page.fill('input[name="password"], input[type="password"]', "TestPass123!");
  await page.click('button[type="submit"]');
  await expect(page.locator('[role="main"], #main-content')).toBeVisible({ timeout: 15_000 });
}

/** Whether node-red answers through the app's proxy. The editor page itself needs no sign-in. */
async function nodeRedAnswers(page: Page): Promise<boolean> {
  const probe = await page.request.fetch("/automation/", { method: "HEAD", failOnStatusCode: false });
  return probe.ok();
}

/** Open the Automation page; returns whether this account may open the editor. */
async function openAutomation(page: Page): Promise<boolean> {
  const config = page.waitForResponse((r) => r.url().includes("/api/automation/editor/runtime-config"));
  await page.goto("/automation");
  const res = await config;
  return res.ok() && Boolean((await res.json()).may_open);
}

const section = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

test.describe("Automation", () => {
  test("the page lists its sections", async ({ page }) => {
    await registerAndSignIn(page);
    await openAutomation(page);
    for (const name of ["Editor", "Templates", "Flows", "Activity", "Events", "Files"]) {
      await expect(section(page, name)).toBeVisible();
    }
  });

  test("flow-built endpoints are not served, whatever the letter case", async ({ page }) => {
    for (const path of ["/automation/hooks/healthz", "/automation/HOOKS/healthz", "/automation/Hooks"]) {
      const res = await page.request.get(path, { failOnStatusCode: false });
      expect(res.status(), path).toBe(404);
    }
  });

  test("the editor loads signed in", async ({ page }) => {
    test.skip(!(await nodeRedAnswers(page)), "node-red is not running");
    await registerAndSignIn(page);
    test.skip(!(await openAutomation(page)), "this account may not open the editor");

    // No Node-RED login: the workspace comes up inside the embedded editor.
    const editor = page.frameLocator('iframe[title="Flow editor"]');
    await expect(editor.locator("#red-ui-workspace")).toBeVisible({ timeout: 30_000 });
  });

  test("a template is added as a disabled flow, and can be added twice", async ({ page }) => {
    test.skip(!(await nodeRedAnswers(page)), "node-red is not running");
    await registerAndSignIn(page);
    test.skip(!(await openAutomation(page)), "this account may not open the editor");

    // Pick a template that is not a system flow: a system flow keeps fixed
    // node ids, so Node-RED holds one copy of it at most.
    const listed = page.waitForResponse((r) => new URL(r.url()).pathname === "/automation/intelfeed-examples");
    await section(page, "Templates").click();
    const templates: { name: string; category: string }[] = await (await listed).json();
    const template = templates.find((t) => t.category !== "system");
    expect(template, "the build ships at least one template").toBeTruthy();

    // The Add button in that template's row: the nearest ancestor of its name that holds a button.
    const add = page
      .getByText(template!.name, { exact: true })
      .first()
      .locator("xpath=ancestor::*[.//button][1]")
      .getByRole("button", { name: "Add", exact: true });
    await expect(add).toBeVisible({ timeout: 20_000 });

    // Each Add posts the template to Node-RED, which answers with the new tab's id.
    const added: string[] = [];
    try {
      for (let i = 0; i < 2; i++) {
        const posted = page.waitForResponse(
          (r) => new URL(r.url()).pathname === "/automation/flow" && r.request().method() === "POST"
        );
        await add.click();
        const res = await posted;
        expect(res.ok(), `add ${i + 1} answered ${res.status()}`).toBe(true);
        added.push((await res.json()).id);
      }
      expect(added[0]).not.toBe(added[1]);

      // Node-RED holds both tabs, and both are disabled.
      for (const id of added) {
        const flow = await page.request.get(`/automation/flow/${id}`);
        expect(flow.ok()).toBe(true);
        expect((await flow.json()).disabled).toBe(true);
      }
    } finally {
      for (const id of added) {
        await page.request.delete(`/automation/flow/${id}`, { failOnStatusCode: false });
      }
    }
  });
});
