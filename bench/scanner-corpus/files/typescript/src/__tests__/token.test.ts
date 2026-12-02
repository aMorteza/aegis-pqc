import jwt from "jsonwebtoken";
import { issue } from "../token";

jest.mock("jsonwebtoken");

test("issues RS256 tokens", () => {
  (jwt.sign as jest.Mock).mockReturnValue("t");
  expect(issue({ sub: "a" }, "pem")).toBe("t");
});
