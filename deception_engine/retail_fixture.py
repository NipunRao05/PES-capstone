"""Immutable Brightcart snapshots generated from one seed and anchor."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from functools import cache
from random import Random
from types import MappingProxyType

from base_world import RETAIL_WORLD


CITIES = (
    ("Bengaluru", "Karnataka", ("560001", "560034", "560066", "560102"), 22),
    ("Mysuru", "Karnataka", ("570001", "570008", "570023"), 4),
    ("Mumbai", "Maharashtra", ("400001", "400050", "400076"), 15),
    ("Pune", "Maharashtra", ("411001", "411014", "411038"), 10),
    ("Hyderabad", "Telangana", ("500001", "500032", "500081"), 11),
    ("Chennai", "Tamil Nadu", ("600001", "600020", "600042"), 9),
    ("Kochi", "Kerala", ("682001", "682020", "682030"), 5),
    ("New Delhi", "Delhi", ("110001", "110016", "110019"), 12),
    ("Jaipur", "Rajasthan", ("302001", "302017", "302021"), 4),
    ("Ahmedabad", "Gujarat", ("380001", "380015", "380054"), 5),
    ("Kolkata", "West Bengal", ("700001", "700019", "700091"), 6),
    ("Bhubaneswar", "Odisha", ("751001", "751024"), 3),
)
FIRST_NAMES = (
    "Aditi", "Ananya", "Aarav", "Dev", "Farah", "Ira", "Kavya", "Kabir", "Meera", "Nikhil",
    "Nisha", "Ojas", "Pari", "Pranav", "Riya", "Rohan", "Sana", "Siddharth", "Tara", "Vihaan",
    "Akash", "Amrita", "Arjun", "Diya", "Gauri", "Harini", "Ishaan", "Leela", "Maya", "Neha",
    "Priya", "Rehan", "Ritika", "Sameer", "Shruti", "Varun", "Vikram", "Zoya",
)
LAST_NAMES = (
    "Bhat", "Bose", "Chatterjee", "Das", "Desai", "Dutta", "George", "Gupta", "Iyer", "Jain",
    "Khan", "Kulkarni", "Menon", "Nair", "Patel", "Rao", "Reddy", "Sen", "Shah", "Verma",
    "Ahuja", "Banerjee", "Chauhan", "Fernandes", "Joshi", "Kapoor", "Mehta", "Mishra",
    "Naik", "Pillai", "Sharma", "Shetty", "Singh", "Srinivasan", "Thomas",
)
CATALOG = (
    ("Home", 299, 1899, ("Cotton Cushion Cover", "Woven Storage Basket", "Bath Towel Set",
                          "Laundry Hamper", "Bedside Organizer")),
    ("Kitchen", 249, 2599, ("Insulated Lunch Box", "Steel Water Bottle", "Ceramic Mug Set",
                             "Stackable Pantry Jar", "Silicone Spatula Set")),
    ("Office", 149, 1199, ("Ruled Desk Notebook", "Fabric Pencil Case", "Desk Document Tray",
                           "Desktop Pen Caddy", "Weekly Planner Pad")),
    ("Computer Accessories", 399, 3499, ("Braided USB-C Cable", "Wireless Mouse", "Laptop Sleeve",
                                          "Desk Mouse Mat", "Adjustable Tablet Stand")),
    ("Personal Care", 179, 1399, ("Travel Grooming Kit", "Soft Hair Brush", "Microfiber Hair Wrap",
                                  "Reusable Face Pads", "Zip Toiletry Pouch")),
    ("Travel", 349, 2999, ("Packing Cube Set", "Foldable Daypack", "Luggage Tag Pair",
                            "Memory Foam Neck Pillow", "Cabin Document Wallet")),
)
PRODUCT_OPTIONS = {
    "Home": ("Slate", "Ivory", "Indigo", "Sand"),
    "Kitchen": ("Classic", "Compact", "Family Size", "Gift Box"),
    "Office": ("Black", "Forest Green", "Stone", "Navy"),
    "Computer Accessories": ("Graphite", "Cloud Grey", "Midnight Blue", "Sage"),
    "Personal Care": ("Charcoal", "Rose", "Natural", "Lavender"),
    "Travel": ("Midnight Blue", "Olive", "Clay", "Charcoal"),
}
ORDER_WINDOWS = {
    "placed": (250, 1, 7), "cancelled": (200, 1, 547), "paid": (250, 1, 10),
    "shipped": (400, 2, 12), "delivered": (600, 9, 547), "refunded": (100, 18, 547),
}
IST = timezone(timedelta(hours=5, minutes=30))
CENT = Decimal("0.01")
REFERENCE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
EMAIL_NAME_BUCKET_WEIGHTS = (52, 28, 15, 5)


def _amount(value: Decimal) -> Decimal:
    return value.quantize(CENT, rounding=ROUND_HALF_UP)


def _timestamp(value: datetime) -> str:
    # SQL timestamps have no time zone; date and time fields represent UTC.
    return value.astimezone(timezone.utc).replace(tzinfo=None).isoformat(sep=" ", timespec="seconds")


def _unique_reference(rng: Random, used: set[str], prefix: str, length: int) -> str:
    while True:
        reference = prefix + "".join(rng.choices(REFERENCE_ALPHABET, k=length))
        if reference not in used:
            used.add(reference)
            return reference


def _shop_time(rng: Random, day: datetime) -> datetime:
    hour = rng.choices((0, 8, 11, 13, 16, 18, 20, 22), (2, 7, 11, 12, 13, 17, 25, 13))[0]
    return day.replace(hour=hour, minute=rng.randrange(60), second=rng.randrange(60))


def _order_days(local_anchor: datetime, minimum: int, maximum: int):
    ages = range(minimum, maximum + 1)
    days = [local_anchor - timedelta(days=age) for age in ages]
    weights = [
        (0.65 ** (age / 365))
        * (1.65 if day.month in (10, 11) else 1.2 if day.month in (12, 1) else 1)
        * (1.2 if day.weekday() >= 5 else 1)
        for age, day in zip(ages, days, strict=True)
    ]
    return days, weights


@cache
def retail_tables():
    """Build the base once per process. Serialize money as exact decimal text."""
    seed = RETAIL_WORLD["fixture_seed"]
    rng = Random(seed)
    email_rng = Random(f"{seed}:customer-email")
    organization = RETAIL_WORLD["organization"]
    anchor = datetime.fromisoformat(organization["reference_date"]).astimezone(IST)
    sizes = {name: table["row_count"] for name, table in RETAIL_WORLD["tables"].items()}
    tables = {table: [] for table in sizes}
    customers, products, orders = (tables[name] for name in ("customers", "products", "orders"))
    items, payments, shipments = (tables[name] for name in ("order_items", "payments", "shipments"))

    emails, phones, skus, payment_refs, tracking_refs = (set() for _ in range(5))
    email_names = set()
    interests, loyalty, product_popularity = {}, {}, {}
    categories = [category for category, *_ in CATALOG]
    domains = organization["email_domains"]
    joined_days = [anchor - timedelta(days=day) for day in range(1, 1251)]
    signups = sorted(_shop_time(rng, day) for day in rng.choices(
        joined_days, weights=range(1500, 250, -1), k=sizes["customers"]
    ))
    for customer_id, joined in enumerate(signups, 1):
        city, state, postal_codes, _ = rng.choices(CITIES, [entry[3] for entry in CITIES])[0]
        first, last = rng.choice(FIRST_NAMES), rng.choice(LAST_NAMES)
        f, l = first.lower(), last.lower()
        local = rng.choices((f"{f}.{l}", f"{f[0]}{l}", f"{l}_{f}", f"{f}{l[0]}"), (52, 23, 10, 15))[0]
        # Preserve the fixture's original name draws and keep domain changes off its RNG stream.
        bucket = rng.choices(range(len(EMAIL_NAME_BUCKET_WEIGHTS)), EMAIL_NAME_BUCKET_WEIGHTS)[0]
        unique_local = local
        while (bucket, unique_local) in email_names:
            unique_local = f"{local}{rng.randrange(11, 10000)}"
        email_names.add((bucket, unique_local))
        unused_domains = [domain for domain in domains if f"{unique_local}@{domain}" not in emails]
        domain = email_rng.choice(unused_domains or domains)
        email = f"{unique_local}@{domain}"
        while email in emails:
            email = f"{local}{email_rng.randrange(11, 10000)}@{domain}"
        emails.add(email)
        # Mask four positions so no complete subscriber number is constructed.
        phone = f"+91 {rng.randrange(60, 100)}XXX X{rng.randrange(10000):04d}"
        while phone in phones:
            phone = f"+91 {rng.randrange(60, 100)}XXX X{rng.randrange(10000):04d}"
        phones.add(phone)
        interests[customer_id] = rng.sample(categories, 2)
        loyalty[customer_id] = 0.15 + rng.gammavariate(0.85, 1)
        customers.append(dict(
            customer_id=customer_id, first_name=first, last_name=last, email=email, phone=phone,
            city=city, state=state, postal_code=rng.choice(postal_codes),
            joined_at=_timestamp(joined), status="active",
        ))

    for category, minimum, maximum, names in CATALOG:
        for name in names:
            base_price = int(rng.triangular(minimum, maximum, minimum * 2)) // 100 * 100
            for variant, surcharge in zip(PRODUCT_OPTIONS[category], (0, 30, 50, 100), strict=True):
                product_id = len(products) + 1
                price = _amount(Decimal(max(minimum, base_price + surcharge + rng.choice((49, 79, 99, 99)))))
                product_popularity[product_id] = rng.lognormvariate(0, 0.95)
                active = rng.random() >= 0.06
                products.append(dict(
                    product_id=product_id,
                    sku=_unique_reference(rng, skus, f"{''.join(word[0] for word in category.split()).upper()}-", 6),
                    product_name=f"{name} - {variant}", category=category, unit_price=str(price),
                    stock_qty=int(rng.lognormvariate(4, 0.9)) if active and rng.random() >= 0.08 else 0,
                    is_active=active,
                ))

    schedule = []
    for status, (count, minimum, maximum) in ORDER_WINDOWS.items():
        days, weights = _order_days(anchor, minimum, maximum)
        schedule.extend((_shop_time(rng, day), status) for day in rng.choices(days, weights, k=count))
    schedule.sort()
    line_counts = [1] * 680 + [2] * 590 + [3] * 260 + [4] * 140 + [5] * 80 + [6] * 50
    rng.shuffle(line_counts)
    recent_buyers = set()
    inactivity_cutoff = anchor - timedelta(days=365)
    for order_id, ((placed_at, status), line_count) in enumerate(zip(schedule, line_counts, strict=True), 1):
        placed = _timestamp(placed_at)
        eligible = [row for row in customers if row["joined_at"] <= placed]
        customer = rng.choices(eligible, [loyalty[row["customer_id"]] for row in eligible])[0]
        customer_id = customer["customer_id"]
        preferences = interests[customer_id]
        subtotal = Decimal(0)
        available = [row for row in products if row["is_active"]]
        for _ in range(line_count):
            weights = [
                product_popularity[row["product_id"]] * (2.1 if row["category"] in preferences else 1)
                for row in available
            ]
            product = rng.choices(available, weights)[0]
            available.remove(product)
            quantity = rng.choices((1, 2, 3, 4), (80, 15, 4, 1))[0]
            price_factor = rng.choices(("1", "0.97", "0.95", "0.90", "0.85"), (68, 8, 13, 8, 3))[0]
            unit_price = _amount(Decimal(product["unit_price"]) * Decimal(price_factor))
            line_total = quantity * unit_price
            subtotal += line_total
            items.append(dict(item_id=len(items) + 1, order_id=order_id, product_id=product["product_id"],
                              quantity=quantity, unit_price=str(unit_price), line_total=str(line_total)))
        promo = rng.choices(("0", "0.05", "0.10", "0.15"), (44, 29, 20, 7) if placed_at.month in (10, 11)
                            else (69, 20, 9, 2))[0]
        discount = _amount(subtotal * Decimal(promo))
        shipping = _amount(Decimal(0 if subtotal - discount >= 1499 else rng.choice((49, 49, 79))))
        tax = _amount((subtotal - discount) * Decimal("0.18"))
        total = str(subtotal - discount + shipping + tax)
        orders.append(dict(order_id=order_id, customer_id=customer_id, placed_at=placed, status=status,
                           subtotal=str(subtotal), discount_amount=str(discount), shipping_fee=str(shipping),
                           tax_amount=str(tax), total_amount=total))

        if status in ("paid", "shipped", "delivered", "refunded"):
            if placed_at >= inactivity_cutoff:
                recent_buyers.add(customer_id)
            method = rng.choices(("upi", "card", "wallet", "net_banking"), (58, 28, 9, 5))[0]
            capture_seconds = rng.randint(20, 480) if method in ("upi", "wallet") else rng.randint(60, 1500)
            payments.append(dict(
                payment_id=len(payments) + 1, order_id=order_id, method=method,
                amount=total, status="refunded" if status == "refunded" else "captured",
                reference=_unique_reference(rng, payment_refs, "pay_", 14),
                paid_at=_timestamp(placed_at + timedelta(seconds=capture_seconds)),
            ))
        if status in ("shipped", "delivered", "refunded"):
            shipped_at = placed_at + timedelta(hours=rng.randint(12, 31), minutes=rng.randrange(60))
            in_south = customer["state"] in ("Karnataka", "Kerala", "Tamil Nadu", "Telangana")
            carrier, prefix = rng.choices(
                (("Banyan Parcel", "BYN"), ("Mango Route Logistics", "MRL"), ("DawnRoad Courier", "DRC")),
                (65, 23, 12) if in_south else (24, 50, 26)
            )[0]
            transit_hours = rng.randint(18, 65) if in_south else rng.randint(44, 145)
            delivered_at = None if status == "shipped" else _timestamp(
                shipped_at + timedelta(hours=transit_hours, minutes=rng.randrange(60))
            )
            shipments.append(dict(
                shipment_id=len(shipments) + 1, order_id=order_id,
                carrier=carrier, tracking_ref=_unique_reference(rng, tracking_refs, prefix, 12),
                status="in_transit" if delivered_at is None else "delivered",
                shipped_at=_timestamp(shipped_at), delivered_at=delivered_at,
            ))

    cutoff_timestamp = _timestamp(inactivity_cutoff)
    for customer in customers:
        if customer["joined_at"] < cutoff_timestamp and customer["customer_id"] not in recent_buyers:
            customer["status"] = "inactive"

    for backup_id in range(1, sizes["backup_history"] + 1):
        start = anchor.replace(hour=2, minute=rng.randint(10, 29), second=rng.randrange(60))
        start -= timedelta(days=sizes["backup_history"] + 1 - backup_id)
        job_type = "full" if start.weekday() == 6 else "incremental"
        failed = backup_id in {13, 32}
        duration = rng.randint(2, 7) if failed else rng.randint(30, 75) if job_type == "full" else rng.randint(7, 25)
        folder, extension = ("logs", "log") if failed else ("snapshots", "sql.zst")
        tables["backup_history"].append(dict(
            backup_id=backup_id, job_type=job_type, status="failed" if failed else "success",
            started_at=_timestamp(start), finished_at=_timestamp(start + timedelta(minutes=duration)),
            storage_hint=(f"https://vault.brightcart.example/brightcart_prod/{folder}/"
                          f"{start:%Y/%m/%d}/{job_type}-{start:%H%M%S}.{extension}"),
        ))

    if {table: len(rows) for table, rows in tables.items()} != sizes:
        raise ValueError("Brightcart fixture counts do not match its schema")
    return MappingProxyType({table: tuple(MappingProxyType(row) for row in rows) for table, rows in tables.items()})
