# Iran Law Office

نسخهٔ آزمایشی سایت معرفی وکیل دادگستری. فارسی، راست‌چین، سازگار با موبایل. هیچ ورود، ثبت‌نام، فرم ارسال، پایگاه داده یا دریافت مدارک ندارد.

## Run
`npm start` — uses Node.js built-in HTTP server and Railway PORT.

اطلاعات واقعی وکیل، اعتبار پروانه، نشانی و اطلاعات تماس باید پیش از انتشار با اجازه وکیل بررسی شوند. هیچ سند هویتی یا اطلاعات موکل در مخزن عمومی قرار نگیرد. این پروژه نمونه است و خدمات حقوقی ارائه نمی‌کند.

## Database foundation
Schema migration 001 is applied transactionally at boot to the project's private DATABASE_URL. No account is created, and no login/register API is enabled. The admin invite policy, approval, quotas, authorization, file encryption and backup must be fully implemented and tested before real client data is accepted. Object storage uses opaque UUID prefixes; legal files do not belong in GitHub or PostgreSQL. Never store real credentials in source.
