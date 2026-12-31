import { expect } from "playwright/test";

// Route handlers and fixture servers run outside the browser's virtual clock.
export function until(predicate, message) {
  return expect.poll(predicate, { message, timeout: 8000, intervals: [10, 20, 50] }).toBeTruthy();
}

export async function answerConfirmation(page, title, choice) {
  const action = { name: title, exact: true };
  await page.locator("#root").getByRole("button", action).click();
  const dialog = page.getByRole("alertdialog", action);
  await dialog.getByRole("button", { name: choice, exact: true }).click();
  await dialog.waitFor({ state: "detached" });
}
