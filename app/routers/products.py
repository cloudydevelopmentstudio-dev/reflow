"""Product catalogue. Reads are public, writes are admin-only.
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.deps import Session, require_admin
from app.models import AuditLog, Product
from app.schemas import ProductIn, ProductOut

router = APIRouter(prefix="/products", tags=["products"])


@router.get("", response_model=list[ProductOut])
async def list_products(session: Session, limit: int = 50, offset: int = 0):
    limit = max(1, min(limit, 100))
    rows = await session.scalars(select(Product).order_by(Product.sku).limit(limit).offset(max(0, offset)))
    return rows.all()


@router.get("/{product_id}", response_model=ProductOut)
async def get_product(product_id: str, session: Session):
    product = await session.get(Product, product_id)
    if product is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "product not found")
    return product


@router.post("", response_model=ProductOut, status_code=status.HTTP_201_CREATED)
async def create_product(body: ProductIn, session: Session, admin=Depends(require_admin)):
    product = Product(**body.model_dump())
    session.add(product)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "sku already exists") from None
    session.add(AuditLog(actor_id=admin.id, action="product.create", target=product.id))
    await session.commit()
    return product
