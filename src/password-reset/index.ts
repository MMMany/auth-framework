export type {
  CreatePasswordResetTokenInput,
  MailMessage,
  MailProvider,
  PasswordResetConfig,
  PasswordResetEmailContent,
  PasswordResetEmailTemplateContext,
  PasswordResetTokenRecord,
  PasswordResetTokenStore,
} from './port.js';

export { ConsoleMailProvider } from './mail/console-mail.provider.js';
export {
  HttpMailApiProvider,
  type FetchLike,
  type HttpMailApiProviderOptions,
} from './mail/http-mail-api.provider.js';
export {
  buildDefaultPasswordResetEmail,
  escapeHtml,
  type DefaultPasswordResetEmailParams,
} from './mail/default-template.js';

export {
  PasswordResetConfirmBodySchema,
  PasswordResetRequestBodySchema,
  createPasswordResetConfirmBodySchema,
  createPasswordResetRequestBodySchema,
  type PasswordResetConfirmBody,
  type PasswordResetRequestBody,
  type PasswordResetRequestSchemaOptions,
} from './schema.js';

export {
  PasswordResetService,
  RESET_REQUEST_GENERIC_MESSAGE,
  type PasswordResetConfirmResult,
  type PasswordResetRequestResult,
  type PasswordResetServiceDependencies,
  type PasswordResetUserRepository,
} from './service.js';

export {
  MongoosePasswordResetTokenStore,
  createMongoosePasswordResetTokenStore,
  createPasswordResetTokenModel,
  createPasswordResetTokenSchema,
  type MongoosePasswordResetTokenStoreOptions,
  type PasswordResetTokenDoc,
} from './mongoose.js';

export {
  createPasswordResetRouter,
  type PasswordResetRouterDependencies,
  type PasswordResetSuccessSerializer,
} from './express.js';
