from fastapi import APIRouter
from app.api.v1.endpoints import health, datasets, alerts, investigations, domains

api_router = APIRouter()

api_router.include_router(health.router, tags=["Health"])
api_router.include_router(datasets.router, prefix="/datasets", tags=["Datasets"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
api_router.include_router(investigations.router, prefix="/investigations", tags=["Investigations"])
api_router.include_router(domains.router, prefix="/domains", tags=["Domain Intelligence"])
