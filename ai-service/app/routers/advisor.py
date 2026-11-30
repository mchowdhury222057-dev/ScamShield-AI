from fastapi import APIRouter

from app.advisor.advisor import respond
from app.schemas import AdvisorRequest, AdvisorResponse

router = APIRouter(prefix="/advisor", tags=["advisor"])


@router.post("/chat", response_model=AdvisorResponse)
async def advisor_chat(req: AdvisorRequest) -> AdvisorResponse:
    return await respond(req)
