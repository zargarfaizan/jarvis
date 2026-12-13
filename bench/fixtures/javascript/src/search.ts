// Product search and account lookups.
import { Request, Response } from "express";
import { Product, User } from "./models";

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export async function searchProducts(req: Request, res: Response) {
  const pattern = new RegExp(req.query.q as string, "i");
  res.json(await Product.find({ name: pattern }));
}

export async function searchProductsSafe(req: Request, res: Response) {
  const term = String(req.query.q ?? "").slice(0, 100);
  const pattern = new RegExp(escapeRegExp(term), "i");
  res.json(await Product.find({ name: pattern }));
}

export async function findAccount(req: Request, res: Response) {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  res.json({ ok: Boolean(user) });
}

export async function findAccountSafe(req: Request, res: Response) {
  const user = await User.findOne({ email: String(req.body.email) });
  res.json({ ok: Boolean(user) });
}
