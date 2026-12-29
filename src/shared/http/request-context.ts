export interface AuthUserContext {
  id: string;
  userId: string;
  org: string;
  partname: string;
  roleCodes: string[];
  permissions: Set<string>;
}

export interface ValidatedRequestData {
  body?: unknown;
  query?: unknown;
  params?: unknown;
}

declare global {
  namespace Express {
    interface Request {
      requestId?: string;
      validated?: ValidatedRequestData;
      auth?: AuthUserContext;
    }
  }
}
