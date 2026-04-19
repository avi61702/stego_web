from pydantic import BaseModel

class TaskResponse(BaseModel):
    task_id: str
    task_type: str
    status: str