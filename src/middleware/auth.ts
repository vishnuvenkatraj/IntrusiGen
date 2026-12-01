import { Request, Response, NextFunction } from "express";
import { verifySessionToken } from "../lib/authCrypto.ts";
import { findUserByUid } from "../db/repository.ts";

export interface AuthenticatedUser {
  uid: string;
  username: string;
  email: string;
}

export interface AuthRequest extends Request {
  user?: AuthenticatedUser;
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    res
      .status(401)
      .json({ error: "Unauthorized: Missing authentication token." });
    return;
  }

  const token = authHeader.split("Bearer ")[1];
  const session = verifySessionToken(token);
  if (!session) {
    res
      .status(401)
      .json({ error: "Unauthorized: Invalid or expired session token." });
    return;
  }

  try {
    const userRecord = await findUserByUid(session.uid);
    if (!userRecord) {
      res.status(401).json({ error: "Unauthorized: Account not found." });
      return;
    }

    req.user = {
      uid: userRecord.uid,
      username: userRecord.username || session.username,
      email: userRecord.email,
    };
    next();
  } catch (error) {
    console.error("Error verifying session user:", error);
    res.status(500).json({ error: "Authentication check failed." });
  }
};
