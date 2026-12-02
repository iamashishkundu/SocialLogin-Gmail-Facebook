// File: social-login-get-me/index.mjs (Runtime: nodejs24.x, arm64)
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
    DynamoDBDocumentClient,
    GetCommand,
    PutCommand,
    UpdateCommand,
} from "@aws-sdk/lib-dynamodb";

const TABLE_NAME = process.env.TABLE_NAME?.trim();
if (!TABLE_NAME) {
    throw new Error("Missing required environment variable: TABLE_NAME");
}

const ddbClient = new DynamoDBClient({});
const docClient = DynamoDBDocumentClient.from(ddbClient, {
    marshallOptions: {
        removeUndefinedValues: true,
    },
});

const jsonResponse = (statusCode, payload) => ({
    statusCode,
    headers: {
        "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
});

const deriveProviderFromClaims = (claims) => {
    const username = claims["cognito:username"] ?? claims.username;
    if (typeof username === "string") {
        if (username.startsWith("Google_")) {
            return "Google";
        }
        if (username.startsWith("Facebook_")) {
            return "Facebook";
        }
    }

    const rawIdentities = claims.identities;
    try {
        const identities =
            typeof rawIdentities === "string"
                ? JSON.parse(rawIdentities)
                : rawIdentities;
        if (Array.isArray(identities) && identities[0]?.providerName) {
            return String(identities[0].providerName);
        }
    } catch {
        // Ignore malformed identities claim and fall back to default
    }

    return "Cognito";
};

const touchLastLogin = async (userId, now) => {
    const result = await docClient.send(
        new UpdateCommand({
            TableName: TABLE_NAME,
            Key: { userId },
            UpdateExpression: "SET lastLoginAt = :now",
            ExpressionAttributeValues: {
                ":now": now,
            },
            ReturnValues: "ALL_NEW",
        })
    );
    return result.Attributes;
};

export const handler = async (event) => {
    const claims = event?.requestContext?.authorizer?.jwt?.claims;
    const userId = claims?.sub;

    if (typeof userId !== "string" || userId.length === 0) {
        return jsonResponse(401, {
            success: false,
            message: "Unauthorized",
        });
    }

    const now = new Date().toISOString();

    try {
        const existing = await docClient.send(
            new GetCommand({
                TableName: TABLE_NAME,
                Key: { userId },
            })
        );

        if (existing.Item) {
            const updatedUser = await touchLastLogin(userId, now);
            return jsonResponse(200, {
                success: true,
                data: { user: updatedUser },
            });
        }

        const fallbackUser = {
            userId,
            provider: deriveProviderFromClaims(claims),
            email: claims.email ?? null,
            name: claims.name ?? null,
            picture: claims.picture ?? null,
            createdAt: now,
            lastLoginAt: now,
        };

        try {
            await docClient.send(
                new PutCommand({
                    TableName: TABLE_NAME,
                    Item: fallbackUser,
                    ConditionExpression: "attribute_not_exists(userId)",
                })
            );
            return jsonResponse(200, {
                success: true,
                data: { user: fallbackUser },
            });
        } catch (putError) {
            if (putError?.name === "ConditionalCheckFailedException") {
                const updatedUser = await touchLastLogin(userId, now);
                return jsonResponse(200, {
                    success: true,
                    data: { user: updatedUser },
                });
            }
            throw putError;
        }
    } catch (error) {
        console.error("getMe DynamoDB error:", error?.name || "UnknownError");
        return jsonResponse(500, {
            success: false,
            message: "Internal server error",
        });
    }
};