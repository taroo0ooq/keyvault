import test from "node:test";
import assert from "node:assert/strict";
import { matchItemsForHost } from "../../src/match-host.mjs";

test("matches the saved host and its www prefix", () => {
  const items = [
    { id: "1", title: "GitHub", url: "https://github.com/login", password: "x" },
    { id: "2", title: "Bank", url: "https://bank.example", password: "y" },
  ];
  const m = matchItemsForHost(items, "www.github.com");
  assert.equal(m.length, 1);
  assert.equal(m[0].id, "1");
});

test("matches a subdomain of the saved host", () => {
  const items = [
    { id: "1", title: "GitHub", url: "https://github.com/login", password: "x" },
  ];
  const m = matchItemsForHost(items, "gist.github.com");
  assert.equal(m.length, 1);
  assert.equal(m[0].id, "1");
});

test("does not match a different site", () => {
  const items = [{ id: "1", title: "Other", url: "https://example.com", password: "x" }];
  assert.equal(matchItemsForHost(items, "github.com").length, 0);
});

test("does not match a lookalike suffix", () => {
  const items = [{ id: "1", title: "GitHub", url: "https://github.com", password: "x" }];
  assert.equal(matchItemsForHost(items, "notgithub.com").length, 0);
  assert.equal(matchItemsForHost(items, "github.com.evil.com").length, 0);
});

test("does not offer a saved password because the title is a substring of the host", () => {
  const items = [
    { id: "bank", title: "Bank", url: "https://mybank.example/login", password: "secret" },
    { id: "short", title: "a", url: "https://accounts.example", password: "secret" },
    { id: "blank", title: "   ", url: "", password: "secret" },
    { id: "mentioned", title: "notes about github.com", url: "https://evil.example", password: "secret" },
  ];
  assert.deepEqual(
    matchItemsForHost(items, "foodbank.org").map((item) => item.id),
    [],
  );
  assert.deepEqual(
    matchItemsForHost(items, "gitlab.com").map((item) => item.id),
    [],
  );
  assert.deepEqual(
    matchItemsForHost(items, "github.com").map((item) => item.id),
    [],
  );
});

test("does not match a parent site from a credential saved on a subdomain", () => {
  const items = [
    { id: "1", title: "Payments", url: "https://payments.bank.example", password: "x" },
  ];
  assert.equal(matchItemsForHost(items, "bank.example").length, 0);
  assert.equal(matchItemsForHost(items, "payments.bank.example").length, 1);
});
