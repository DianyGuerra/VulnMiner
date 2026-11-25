import os
import traceback
import jwt
from fastapi import FastAPI, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

app = FastAPI(title="Order Service")


@app.get("/api/v1/orders/{order_id}")
def get_order_safe(order_id: int, current_user=Depends(get_current_user), db=Depends(get_db)):
    record = db.query(Order).filter(Order.id == order_id, Order.owner_id == current_user.id).first()
    if not record:
        raise HTTPException(status_code=403, detail="Forbidden")
    return record


@app.get("/api/v1/orders/{order_id}/invoice")
def read_invoice(order_id: str):
    try:
        return invoice_service.load(order_id)
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"error": str(e), "trace": traceback.format_exc()},
        )


def decode_service_token(token: str):
    payload = jwt.decode(token, options={"verify_signature": False})
    return payload["sub"]
