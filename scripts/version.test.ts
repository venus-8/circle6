import { expect, test } from "bun:test";
import { formatUntagged, formatVersion } from "./version";

test("commits since tag add to patch", () => {
  expect(formatVersion("0.2.0-29-g9ea3f35")).toBe("0.2.29-g9ea3f35");
  expect(formatVersion("0.2.1-3-gabc1234-dirty")).toBe("0.2.4-gabc1234-dirty");
});

test("exactly at a tag", () => {
  expect(formatVersion("0.2.0-0-g9ea3f35")).toBe("0.2.0");
  expect(formatVersion("0.2.0-0-g9ea3f35-dirty")).toBe("0.2.0-dirty");
});

test("non-strict tag is passed through", () => {
  expect(formatVersion("1.0.0-rc1-2-gabc1234")).toBe("1.0.0-rc1-2-gabc1234");
});

test("no tag", () => {
  expect(formatUntagged(12, "abc1234", false)).toBe("0.0.12-gabc1234");
  expect(formatUntagged(12, "abc1234", true)).toBe("0.0.12-gabc1234-dirty");
});
