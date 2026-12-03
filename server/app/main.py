# import dependencies
from dotenv import load_dotenv
import os

# load environment variable
load_dotenv(dotenv_path="C:/Users/HP/Desktop/Python-Notes/myBlog/server/app/utility/platform/.env")

from app.cores.logging import setup_logging
from app.cores import stripe
from contextlib import asynccontextmanager
from guard.lifespan import guard_lifespan
from fastapi import FastAPI, HTTPException
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from app.rate_limit.limiter import limiter
from starlette.exceptions import HTTPException as StarletteHTTPException
from app.cores.redis import redis_client
from app.cores.middleware import(
    RequestIDMiddleware,
    SecurityHeadersMiddleware, 
    CustomCORSMiddleware,
    TenantContextMiddleware,
    IdempotencyMiddleware,
    GoogleOAuthBypassASGI
)

from app.cores.exceptions import (
    http_exception_handler,
    unhandled_exception_handler,
    value_error_handler
)

from app.cruds.platform import users
from app.cruds.platform import global_admins, login, social_login
from app.cruds.tenant import admin_router, members_router, tenant_router
from app.cruds.api_project import api 
from guard import SecurityMiddleware
from app.cores.security import security_config
from starlette.middleware.sessions import SessionMiddleware
from app.cruds.stripe import billing, webhook
from app.cruds.cargo_map import algorithm1, algorithm2




# set up logging
setup_logging()



# retrieve social-login secret-key
authlib_secret_key=os.getenv("AUTHLIB_SECRET_KEY")    
    


# application lifespan
@asynccontextmanager
async def lifespan(app: FastAPI): 
    async with guard_lifespan(app):
        yield

    # close redis connection pool
    await redis_client.close()
        
        
        
# initialize fastapi
app = FastAPI(lifespan=lifespan)



# instantiate rate-limiter
app.state.limiter = limiter



# add global exception handlers
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_exception_handler(Exception, unhandled_exception_handler)
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_exception_handler(ValueError, value_error_handler)




# add middlewares
app.add_middleware(CustomCORSMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(SecurityMiddleware, config=security_config)
app.add_middleware(RequestIDMiddleware)
app.add_middleware(IdempotencyMiddleware)
app.add_middleware(
    SessionMiddleware, 
    secret_key=authlib_secret_key,
    session_cookie="agentic_auth_session",
    max_age=300,
    same_site="lax",
    https_only=False
)
app.add_middleware(TenantContextMiddleware)
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(GoogleOAuthBypassASGI)




# add routers
app.include_router(login.router, prefix="/v1")
app.include_router(social_login.router, prefix="/v1")
app.include_router(users.router, prefix="/v1")
app.include_router(global_admins.router, prefix="/v1") 
app.include_router(tenant_router.router, prefix="/v1")
app.include_router(admin_router.router, prefix="/v1")
app.include_router(members_router.router, prefix="/v1")
app.include_router(api.router, prefix="/v1")
app.include_router(billing.router, prefix="/v1")
app.include_router(webhook.router, prefix="/v1")
app.include_router(algorithm1.router, prefix="/v1")
app.include_router(algorithm2.router, prefix="/v1")
