import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user, get_db
from app.core.rate_limit import (
    ScanAdmissionSlot,
    scan_admission_control,
    scan_delete_rate_limiter,
    scan_detail_rate_limiter,
    scan_history_rate_limiter,
    scan_rate_limiter,
)
from app.core.scan_concurrency_redis import RedisScanAdmissionSlot
from app.models.user import User
from app.schemas.scan import AnalysisMode, ScanRequest, ScanResponse, Verdict
from app.services.scan_services import (
    ScanValidationError,
    ScanServiceUnavailableError,
    _emit_scan_telemetry,
    create_scan,
    delete_scan,
    get_scan_by_id,
    get_user_scans,
)

router = APIRouter(prefix="/scan", tags=["Scan"])


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan_endpoint(
    scan_request: ScanRequest,
    raw_request: Request = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(scan_rate_limiter),
    slot: ScanAdmissionSlot | RedisScanAdmissionSlot = Depends(scan_admission_control),
):
    if hasattr(slot, "accept_worker") and not slot.accept_worker():
        raise HTTPException(
            status_code=status.HTTP_499_CLIENT_CLOSED_REQUEST if hasattr(status, "HTTP_499_CLIENT_CLOSED_REQUEST") else 499,
            detail="Request was cancelled before scan processing began",
        )
    scan_completed = False
    try:
        result = create_scan(content=scan_request.content, user_id=current_user.id, db=db)
        scan_completed = True
        return result
    except ScanValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except ScanServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=exc.message,
            headers={"Retry-After": str(exc.retry_after)},
        )
    finally:
        if hasattr(slot, "release_from_worker"):
            slot.release_from_worker()
        if getattr(slot, "ownership_lost", False) is True:
            _emit_scan_telemetry(
                event="scan_lease_ownership_lost_on_completion",
                level=logging.WARNING,
                payload={
                    "event": "scan_lease_ownership_lost_on_completion",
                    "user_id": current_user.id,
                    "scan_completed": scan_completed,
                },
            )


@router.get("/", response_model=list[ScanResponse], status_code=status.HTTP_200_OK)
def get_user_scans_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    analysis_mode: AnalysisMode | None = Query(default=None),
    verdict: Verdict | None = Query(default=None),
    current_user: User = Depends(scan_history_rate_limiter),
    db: Session = Depends(get_db),
):
    actual_limit = limit.default if hasattr(limit, "default") else limit
    actual_offset = offset.default if hasattr(offset, "default") else offset
    actual_mode = analysis_mode.default if hasattr(analysis_mode, "default") else analysis_mode
    actual_verdict = verdict.default if hasattr(verdict, "default") else verdict

    return get_user_scans(
        user_id=current_user.id,
        db=db,
        limit=actual_limit,
        offset=actual_offset,
        analysis_mode=actual_mode,
        verdict=actual_verdict,
    )


@router.get("/{scan_id}", response_model=ScanResponse, status_code=status.HTTP_200_OK)
def get_scan_by_id_endpoint(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(scan_detail_rate_limiter),
):
    scan = get_scan_by_id(scan_id=scan_id, user_id=current_user.id, db=db)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )
    return scan


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_scan_endpoint(
    scan_id: int,
    response: Response = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(scan_delete_rate_limiter),
):
    success = delete_scan(scan_id=scan_id, user_id=current_user.id, db=db)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )
    if response is not None:
        response.status_code = status.HTTP_204_NO_CONTENT
        return response
    return Response(status_code=status.HTTP_204_NO_CONTENT)
